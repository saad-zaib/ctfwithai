
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parents[2] / '.env')

import hashlib
import hmac
import os
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Generator, List, Optional

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey,
    Index, Integer, String, Text, JSON, UniqueConstraint,
    create_engine, func, text,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, declarative_base, sessionmaker

# ============================================================
# Configuration — fail fast, never fall back to root/localhost
# ============================================================

def _require_env(name: str) -> str:
    """Raise immediately if a required environment variable is absent."""
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"Required environment variable '{name}' is not set. "
            "Check your .env file."
        )
    return value


DATABASE_URL   = _require_env('DATABASE_URL')          # [FIX-C3]
FLAG_HMAC_KEY  = _require_env('FLAG_HMAC_KEY').encode()  # [FIX-C4]


# ============================================================
# Flag hashing utilities  [FIX-C4]
# ============================================================

def hash_flag(flag: str) -> str:
    """
    Return the HMAC-SHA256 hex digest of a flag.
    This is the value that must be stored in the DB.
    Never store raw flag text.
    """
    return hmac.new(FLAG_HMAC_KEY, flag.strip().encode(), hashlib.sha256).hexdigest()


def verify_flag(submitted: str, stored_hash: str) -> bool:
    """
    Constant-time comparison of a submitted flag against the stored hash.
    Use this in the flag-submission route instead of plain string equality.
    """
    return hmac.compare_digest(hash_flag(submitted), stored_hash)


# ============================================================
# Engine & Session Setup
# ============================================================

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    pool_recycle=3600,
    echo=False,
    connect_args={"connect_timeout": 10}
)

SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
Base = declarative_base()


# ============================================================
# Helpers
# ============================================================

def _now() -> datetime:
    """Single source of truth for timezone-aware UTC now."""
    return datetime.now(timezone.utc)

def _bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


_DEFAULT_BILLING_LIMIT_ENFORCED = _bool_env("BILLING_ENFORCE_LIMITS_DEFAULT", False)
_PLAN_LIMIT_ENFORCEMENT = {
    "free": _bool_env("BILLING_ENFORCE_LIMIT_FREE", _DEFAULT_BILLING_LIMIT_ENFORCED),
    "pro": _bool_env("BILLING_ENFORCE_LIMIT_PRO", _DEFAULT_BILLING_LIMIT_ENFORCED),
    "pro_plus": _bool_env("BILLING_ENFORCE_LIMIT_PRO_PLUS", _DEFAULT_BILLING_LIMIT_ENFORCED),
    "enterprise": _bool_env("BILLING_ENFORCE_LIMIT_ENTERPRISE", _DEFAULT_BILLING_LIMIT_ENFORCED),
}
_AUTO_CREATE_TABLES = _bool_env("DATABASE_AUTO_CREATE_TABLES", False)


def _row_to_dict(row) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return {col.name: getattr(row, col.key) for col in row.__table__.columns}


def _machine_row_to_dict(row) -> Dict[str, Any]:
    return {
        'machine_id':   row.machine_id,
        'blueprint_id': row.blueprint_id,
        'variant':      row.variant,
        'difficulty':   row.difficulty,
        # flag_hash intentionally excluded — never send the hash to clients
        'port':         row.port,
    }


# ============================================================
# Allowed columns for proxy classes  [FIX-S1]
# ============================================================

_USER_READABLE_COLS = frozenset({
    'user_id', 'username', 'email', 'phone', 'full_name', 'role',
    'organization_id', 'total_points', 'machines_solved',
    'campaigns_completed', 'current_streak', 'longest_streak',
    'preferences', 'created_at', 'updated_at', 'last_activity_at',
    # 'password' deliberately absent — proxies must never filter/expose it
})

_USER_WRITABLE_COLS = frozenset({
    'username', 'email', 'phone', 'full_name', 'role', 'organization_id',
    'total_points', 'machines_solved', 'campaigns_completed',
    'current_streak', 'longest_streak', 'preferences',
    'updated_at', 'last_activity_at',
    # 'password' must be updated via a dedicated change-password method only
})

_CAMPAIGN_READABLE_COLS = frozenset({
    'campaign_id', 'campaign_name', 'user_id', 'difficulty',
    'machine_count', 'status', 'machines_solved', 'total_points',
    'created_at', 'started_at', 'completed_at',
    'time_limit_minutes', 'created_by_role', 'organization_id', 'max_shares',
})

_CAMPAIGN_WRITABLE_COLS = frozenset({
    'campaign_name', 'status', 'machines_solved', 'total_points',
    'started_at', 'completed_at',
    'time_limit_minutes',
})

_PROGRESS_READABLE_COLS = frozenset({
    'user_id', 'machine_id', 'campaign_id', 'solved',
    'attempts', 'hints_used', 'time_spent', 'solve_time',
    'points_earned', 'started_at', 'completed_at',
})

_SUBMISSION_READABLE_COLS = frozenset({
    'submission_id', 'user_id', 'machine_id', 'campaign_id',
    'correct', 'points_awarded', 'submitted_at',
    # 'submitted_flag' omitted — proxies should not filter by raw flag text
})


# ============================================================
# Table Definitions
# ============================================================

class OrganizationTable(Base):
    __tablename__ = 'organizations'

    id              = Column(Integer,     primary_key=True, autoincrement=True)
    organization_id = Column(String(64),  unique=True, nullable=False, index=True)
    name            = Column(String(256), nullable=False)
    created_at      = Column(DateTime,    default=_now)


class UserTable(Base):
    __tablename__ = 'users'

    id               = Column(Integer,    primary_key=True, autoincrement=True)
    user_id          = Column(String(64), unique=True, nullable=False, index=True)
    username         = Column(String(128),unique=True, nullable=False)
    email            = Column(String(256),unique=True, nullable=False, index=True)
    phone            = Column(String(32), nullable=True)
    password         = Column(String(256),nullable=False)
    full_name        = Column(String(256),nullable=True)
    role             = Column(String(32), nullable=False, default='individual')

    organization_id  = Column(
        String(64),
        ForeignKey('organizations.organization_id', ondelete='SET NULL'),
        nullable=True,
        index=True,
    )

    total_points        = Column(Integer, default=0)
    machines_solved     = Column(Integer, default=0)
    campaigns_completed = Column(Integer, default=0)
    current_streak      = Column(Integer, default=0)
    longest_streak      = Column(Integer, default=0)

    preferences = Column(JSON, default=dict)

    created_at       = Column(DateTime, default=_now)
    updated_at       = Column(DateTime, default=_now, onupdate=_now)
    last_activity_at = Column(DateTime, default=_now, index=True)  # [FIX-S3]


class CampaignTable(Base):
    __tablename__ = 'campaigns'

    id            = Column(Integer,     primary_key=True, autoincrement=True)
    campaign_id   = Column(String(64),  unique=True, nullable=False, index=True)
    campaign_name = Column(String(256), nullable=False)
    user_id       = Column(String(64),  nullable=False, index=True)
    difficulty    = Column(Integer,     nullable=False)
    machine_count = Column(Integer,     nullable=False)
    status        = Column(String(32),  nullable=False, default='active')

    machines_solved = Column(Integer, default=0)
    total_points    = Column(Integer, default=0)

    # Campaign system additions
    time_limit_minutes = Column(Integer, default=30)            # default 30 min
    created_by_role    = Column(String(32), default='individual')  # who created it
    organization_id    = Column(String(64), nullable=True, index=True)
    max_shares         = Column(Integer, default=5)             # for friend sharing

    created_at   = Column(DateTime, default=_now, index=True)
    started_at   = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    deleted_at   = Column(DateTime, nullable=True, index=True)  # [FIX-R1] soft delete

    __table_args__ = (
        Index('idx_campaign_user_created', 'user_id', 'created_at'),
        Index('idx_campaign_org', 'organization_id'),
    )


class CampaignMachineTable(Base):
    """One row per machine in a campaign."""
    __tablename__ = 'campaign_machines'

    id           = Column(Integer,     primary_key=True, autoincrement=True)
    campaign_id  = Column(
        String(64),
        ForeignKey('campaigns.campaign_id', ondelete='CASCADE'),
        nullable=False,
        index=True,
    )
    machine_id   = Column(String(64),  nullable=False)
    blueprint_id = Column(Text,        nullable=False)
    variant      = Column(String(256), nullable=False)
    difficulty   = Column(Integer,     nullable=False)
    flag_hash    = Column(String(64),  nullable=False)  # [FIX-C4] HMAC-SHA256 hex digest
    port         = Column(Integer,     nullable=True)
    position     = Column(Integer,     nullable=False, default=0)
    created_at   = Column(DateTime,    default=_now)

    __table_args__ = (
        Index('idx_cm_campaign_position', 'campaign_id', 'position'),
        Index('idx_cm_machine_id',        'machine_id'),
        Index('idx_cm_campaign_machine',  'campaign_id', 'machine_id', unique=True),
    )


class ProgressTable(Base):
    __tablename__ = 'progress'

    id          = Column(Integer,  primary_key=True, autoincrement=True)
    user_id     = Column(String(64), nullable=False)
    machine_id  = Column(String(64), nullable=False)
    campaign_id = Column(String(64), nullable=False)

    solved      = Column(Boolean, default=False)
    attempts    = Column(Integer, default=0)
    hints_used  = Column(Integer, default=0)

    time_spent  = Column(Integer, default=0)
    solve_time  = Column(Integer, nullable=True)

    points_earned = Column(Integer, default=0)

    started_at   = Column(DateTime, default=_now)
    completed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index(
            'idx_progress_user_machine_campaign',
            'user_id', 'machine_id', 'campaign_id',
            unique=True,
        ),
        Index('idx_progress_campaign',   'user_id', 'campaign_id'),
        Index('idx_progress_machine_id', 'machine_id'),  # [FIX-P3]
    )


class SubmissionTable(Base):
    __tablename__ = 'flag_submissions'

    id            = Column(Integer,    primary_key=True, autoincrement=True)
    submission_id = Column(String(64), unique=True, nullable=False)
    user_id       = Column(String(64), nullable=False, index=True)
    machine_id    = Column(String(64), nullable=False)
    campaign_id   = Column(String(64), nullable=False)

    submitted_flag = Column(Text,    nullable=False)
    correct        = Column(Boolean, nullable=False)
    points_awarded = Column(Integer, default=0)

    ip_address = Column(String(64), nullable=True)
    user_agent = Column(Text,       nullable=True)

    submitted_at = Column(DateTime, default=_now, index=True)


class HintUsageTable(Base):
    __tablename__ = 'hint_usage'

    id           = Column(Integer,    primary_key=True, autoincrement=True)
    user_id      = Column(String(64), nullable=False, index=True)
    machine_id   = Column(String(64), nullable=False)
    campaign_id  = Column(String(64), nullable=False)
    hint_number  = Column(Integer,    nullable=False)
    hint_content = Column(Text,       nullable=False)
    points_cost  = Column(Integer,    default=0)
    used_at      = Column(DateTime,   default=_now)

    __table_args__ = (
        Index(
            'idx_hint_usage_unique',
            'user_id', 'machine_id', 'campaign_id', 'hint_number',
            unique=True,
        ),
    )


class AchievementTable(Base):
    __tablename__ = 'achievements'

    id               = Column(Integer,    primary_key=True, autoincrement=True)
    achievement_id   = Column(String(64), unique=True, nullable=False)
    name             = Column(String(128),nullable=False)
    description      = Column(Text,       nullable=True)
    achievement_type = Column(String(64), nullable=False)
    criteria         = Column(JSON,       default=dict)
    points           = Column(Integer,    default=0)
    badge_url        = Column(String(512),nullable=True)


class UserAchievementTable(Base):
    __tablename__ = 'user_achievements'

    id                  = Column(Integer,    primary_key=True, autoincrement=True)
    user_id             = Column(String(64), nullable=False, index=True)
    achievement_id      = Column(String(64), nullable=False)
    earned_at           = Column(DateTime,   default=_now)
    related_machine_id  = Column(String(64), nullable=True)
    related_campaign_id = Column(String(64), nullable=True)


class SessionTable(Base):
    """One row per user session."""
    __tablename__ = 'sessions'

    id           = Column(Integer,    primary_key=True, autoincrement=True)
    session_id   = Column(String(64), unique=True, nullable=False, index=True)
    user_id      = Column(String(64), nullable=False, index=True)
    ip_address   = Column(String(64), nullable=True)
    user_agent   = Column(Text,       nullable=True)

    flags_submitted  = Column(Integer, default=0)
    hints_requested  = Column(Integer, default=0)
    started_at       = Column(DateTime, default=_now, index=True)
    last_activity    = Column(DateTime, default=_now)
    ended_at         = Column(DateTime, nullable=True)

    __table_args__ = (
        Index('idx_session_user_started', 'user_id', 'started_at'),
    )


class SessionMachineVisitTable(Base):
    """One row per machine visited per session."""
    __tablename__ = 'session_machine_visits'

    id         = Column(Integer,    primary_key=True, autoincrement=True)
    session_id = Column(
        String(64),
        ForeignKey('sessions.session_id', ondelete='CASCADE'),
        nullable=False,
        index=True,
    )
    machine_id = Column(String(64), nullable=False)
    visited_at = Column(DateTime,   default=_now, nullable=False)

    __table_args__ = (
        Index('idx_smv_session',         'session_id'),
        Index('idx_smv_machine',         'machine_id'),
        Index('idx_smv_session_machine', 'session_id', 'machine_id', unique=True),
    )


class PasswordResetTokenTable(Base):
    __tablename__ = 'password_reset_tokens'

    id         = Column(Integer,     primary_key=True, autoincrement=True)
    token      = Column(String(128), unique=True, nullable=False, index=True)
    email      = Column(String(256), nullable=False, index=True)
    expires_at = Column(DateTime,    nullable=False, index=True)
    created_at = Column(DateTime,    default=_now)


class PendingRegistrationTable(Base):
    """
    Stores pre-verified registration data.
    IMPORTANT: 'password' here must already be bcrypt-hashed by the
    calling route before it is written here. Never store plaintext passwords.
    """
    __tablename__ = 'pending_registrations'

    id         = Column(Integer,     primary_key=True, autoincrement=True)
    username   = Column(String(128), nullable=False)
    full_name  = Column(String(256), nullable=True)
    email      = Column(String(256), nullable=False, index=True)
    phone      = Column(String(32),  nullable=True)
    password   = Column(String(256), nullable=False)  # must be pre-hashed
    role       = Column(String(32),  nullable=False, default='individual')
    otp        = Column(String(4),   nullable=False)
    attempts   = Column(Integer,     default=0)
    expires_at = Column(DateTime,    nullable=False, index=True)
    created_at = Column(DateTime,    default=_now)


class UserLegalAcceptanceTable(Base):
    """
    Stores legal-document acceptance state for users.
    Keep this separate from `users` to avoid schema coupling.
    """
    __tablename__ = 'user_legal_acceptances'

    id          = Column(Integer,    primary_key=True, autoincrement=True)
    user_id     = Column(String(64), nullable=False, index=True)
    doc_type    = Column(String(64), nullable=False, default='terms')
    version     = Column(String(32), nullable=False, default='v1')
    accepted_at = Column(DateTime,   default=_now, nullable=False)
    source      = Column(String(64), nullable=True)  # register/login/manual
    created_at  = Column(DateTime,   default=_now)
    updated_at  = Column(DateTime,   default=_now, onupdate=_now)

    __table_args__ = (
        UniqueConstraint('user_id', 'doc_type', name='uq_user_doc_acceptance'),
        Index('idx_ula_doc_type', 'doc_type'),
    )


class UserSubscriptionTable(Base):
    """
    Billing state mapped from Paddle events.
    One active subscription record per user.
    """
    __tablename__ = 'user_subscriptions'

    id                         = Column(Integer,    primary_key=True, autoincrement=True)
    user_id                    = Column(String(64), nullable=False, unique=True, index=True)
    plan_code                  = Column(String(32), nullable=False, default='free')
    status                     = Column(String(32), nullable=False, default='active')
    monthly_token_limit        = Column(Integer,    nullable=False, default=10000)
    paddle_customer_id         = Column(String(128), nullable=True, index=True)
    paddle_subscription_id     = Column(String(128), nullable=True, unique=True, index=True)
    paddle_price_id            = Column(String(128), nullable=True, index=True)
    cancel_at_period_end       = Column(Boolean, default=False)
    current_period_start       = Column(DateTime, nullable=True)
    current_period_end         = Column(DateTime, nullable=True)
    billing_metadata           = Column("metadata", JSON, default=dict)
    created_at                 = Column(DateTime, default=_now)
    updated_at                 = Column(DateTime, default=_now, onupdate=_now)


class BillingWebhookEventTable(Base):
    """
    Raw webhook payloads for traceability + idempotency.
    """
    __tablename__ = 'billing_webhook_events'

    id           = Column(Integer,    primary_key=True, autoincrement=True)
    event_id     = Column(String(128), nullable=False, unique=True, index=True)
    event_type   = Column(String(128), nullable=False, index=True)
    status       = Column(String(32), nullable=False, default='received')  # received|processed|ignored|failed
    payload      = Column(JSON, default=dict)
    received_at  = Column(DateTime, default=_now)
    processed_at = Column(DateTime, nullable=True)


class BillingPaymentRequestTable(Base):
    """
    Manual Payoneer billing request raised by a user for plan upgrade.
    """
    __tablename__ = 'billing_payment_requests'

    id                          = Column(Integer,    primary_key=True, autoincrement=True)
    request_id                  = Column(String(64), nullable=False, unique=True, index=True)
    user_id                     = Column(String(64), nullable=False, index=True)
    target_plan_code            = Column(String(32), nullable=False)
    amount_usd                  = Column(Float, nullable=False, default=0)
    currency                    = Column(String(8), nullable=False, default='USD')
    reference_code              = Column(String(64), nullable=False, unique=True, index=True)
    status                      = Column(String(32), nullable=False, default='awaiting_payment', index=True)
    expires_at                  = Column(DateTime, nullable=True, index=True)
    payee_details               = Column(JSON, default=dict)
    payment_metadata            = Column("metadata", JSON, default=dict)

    proof_submitted_at          = Column(DateTime, nullable=True)
    proof_transaction_id        = Column(String(128), nullable=True, index=True)
    proof_payer_name            = Column(String(256), nullable=True)
    proof_payer_email           = Column(String(256), nullable=True)
    proof_amount                = Column(Float, nullable=True)
    proof_currency              = Column(String(8), nullable=True)
    proof_paid_at               = Column(DateTime, nullable=True)
    proof_notes                 = Column(Text, nullable=True)
    proof_attachment_url        = Column(String(1024), nullable=True)

    review_admin_user_id        = Column(String(64), nullable=True, index=True)
    review_decision             = Column(String(32), nullable=True)
    review_reason               = Column(Text, nullable=True)
    reviewed_at                 = Column(DateTime, nullable=True)
    applied_at                  = Column(DateTime, nullable=True)
    canceled_at                 = Column(DateTime, nullable=True)

    created_at                  = Column(DateTime, default=_now, index=True)
    updated_at                  = Column(DateTime, default=_now, onupdate=_now)

    __table_args__ = (
        Index('idx_bpr_user_status', 'user_id', 'status'),
        Index('idx_bpr_user_created', 'user_id', 'created_at'),
    )


class BillingPaymentRequestEventTable(Base):
    """
    Immutable timeline for payment request state transitions.
    """
    __tablename__ = 'billing_payment_request_events'

    id             = Column(Integer,    primary_key=True, autoincrement=True)
    request_id     = Column(String(64), nullable=False, index=True)
    actor_user_id  = Column(String(64), nullable=True, index=True)
    event_type     = Column(String(64), nullable=False, index=True)
    details        = Column(JSON, default=dict)
    created_at     = Column(DateTime, default=_now, index=True)

    __table_args__ = (
        Index('idx_bpre_request_created', 'request_id', 'created_at'),
    )


class TokenUsageRecordTable(Base):
    """
    Authoritative token accounting per request for plan enforcement.
    """
    __tablename__ = 'token_usage_records'

    id            = Column(Integer,    primary_key=True, autoincrement=True)
    request_id    = Column(String(64), nullable=False, unique=True, index=True)
    user_id       = Column(String(64), nullable=False, index=True)
    model         = Column(String(128), nullable=True)
    period_key    = Column(String(7), nullable=False, index=True)  # YYYY-MM (UTC)
    input_tokens  = Column(Integer, default=0)
    output_tokens = Column(Integer, default=0)
    total_tokens  = Column(Integer, default=0)
    created_at    = Column(DateTime, default=_now, index=True)

    __table_args__ = (
        Index('idx_token_user_period', 'user_id', 'period_key'),
    )


class GeneratedMachineTable(Base):
    """
    Permanent MySQL record for every machine produced by the
    VulnForge / bridge.py pipeline.

    flag_content has been replaced with flag_hash. [FIX-C4]
    bridge.py must call hash_flag() before writing here.
    """
    __tablename__ = 'generated_machines'

    id           = Column(Integer,     primary_key=True, autoincrement=True)
    machine_id   = Column(String(64),  unique=True, nullable=False, index=True)
    job_id       = Column(String(64),  nullable=False, index=True)
    user_id      = Column(String(64),  nullable=True,  index=True)

    cve_id       = Column(String(256),  nullable=False)
    difficulty   = Column(String(32),  nullable=False, default='medium')

    port         = Column(Integer,     nullable=True)
    access_url   = Column(String(512), nullable=True)
    machine_dir  = Column(String(512), nullable=False)
    service_name = Column(String(128), nullable=True)

    flag_location = Column(String(256), nullable=True)
    flag_hash     = Column(String(64),  nullable=True)   # [FIX-C4] HMAC-SHA256

    # AI-driven access profile — determines terminal, VPN, SSH access
    access_profile = Column(JSON, nullable=True)
    # Example: {
    #   "access_type": "shell",          # http_only | shell | network
    #   "terminal_enabled": true,
    #   "vpn_enabled": true,
    #   "ssh_enabled": true,
    #   "ssh_user": "ctfuser",
    #   "ssh_password": "random123",
    #   "exposed_ports": [80, 22],
    #   "vpn_ip": "10.13.37.5"
    # }

    writeup_md = Column(Text,       nullable=True)

    status     = Column(String(32), nullable=False, default='ready', index=True)
    created_at = Column(DateTime,   default=_now, index=True)
    ready_at   = Column(DateTime,   nullable=True)
    expires_at = Column(DateTime,   nullable=True, index=True)
    last_extended_at = Column(DateTime, nullable=True, index=True)
    deleted_at = Column(DateTime,   nullable=True, index=True)  # [FIX-R1] soft delete

    __table_args__ = (
        Index('idx_gm_user_status',  'user_id', 'status'),
        Index('idx_gm_user_created', 'user_id', 'created_at'),
    )


class LabChatReviewTable(Base):
    """One-time review captured after a user's first LabChat machine."""
    __tablename__ = 'labchat_reviews'

    id          = Column(Integer,    primary_key=True, autoincrement=True)
    user_id     = Column(String(64), unique=True, nullable=False, index=True)
    would_pay   = Column(Boolean,    nullable=False)
    why         = Column(String(500), nullable=False)
    machine_id  = Column(String(64), nullable=True)
    created_at  = Column(DateTime,   default=_now, index=True)
    updated_at  = Column(DateTime,   default=_now, onupdate=_now)


class VPNPeerTable(Base):
    """Per-user WireGuard VPN peer for accessing CTF lab containers."""
    __tablename__ = 'vpn_peers'

    id          = Column(Integer,    primary_key=True, autoincrement=True)
    user_id     = Column(String(64), nullable=False, index=True)
    machine_id  = Column(String(64), nullable=False, index=True)
    public_key  = Column(String(64), nullable=False)
    private_key = Column(Text,       nullable=False)   # stored encrypted
    assigned_ip = Column(String(32), nullable=False)
    config_text = Column(Text,       nullable=True)     # full .conf content
    created_at  = Column(DateTime,   default=_now)
    revoked_at  = Column(DateTime,   nullable=True)

    __table_args__ = (
        Index('idx_vpn_user_machine', 'user_id', 'machine_id'),
    )


# ============================================================
# Campaign Assignment & Grading Tables
# ============================================================

class TeacherStudentTable(Base):
    """Links teachers (enterprise_staff) to their uploaded students (individual)."""
    __tablename__ = 'teacher_students'

    id          = Column(Integer,    primary_key=True, autoincrement=True)
    teacher_id  = Column(String(64), nullable=False, index=True)
    student_id  = Column(String(64), nullable=False, index=True)
    created_at  = Column(DateTime,   default=_now)

    __table_args__ = (
        Index('idx_ts_teacher_student', 'teacher_id', 'student_id', unique=True),
    )


class TeacherSettingsTable(Base):
    """Per-teacher configurable limits (CSV upload quota etc.)."""
    __tablename__ = 'teacher_settings'

    id            = Column(Integer,    primary_key=True, autoincrement=True)
    teacher_id    = Column(String(64), unique=True, nullable=False, index=True)
    max_students  = Column(Integer,    default=30)
    csv_uploaded  = Column(Boolean,    default=False)
    updated_at    = Column(DateTime,   default=_now, onupdate=_now)
    updated_by    = Column(String(64), nullable=True)  # admin who changed it


class CampaignAssignmentTable(Base):
    """Links campaigns to assigned users (students or friends)."""
    __tablename__ = 'campaign_assignments'

    id          = Column(Integer,    primary_key=True, autoincrement=True)
    campaign_id = Column(String(64), nullable=False, index=True)
    user_id     = Column(String(64), nullable=False, index=True)
    assigned_by = Column(String(64), nullable=False)
    assigned_at = Column(DateTime,   default=_now)
    started_at  = Column(DateTime,   nullable=True)
    expires_at  = Column(DateTime,   nullable=True)
    status      = Column(String(32), default='pending')  # pending/active/completed/expired

    __table_args__ = (
        Index('idx_ca_campaign_user', 'campaign_id', 'user_id', unique=True),
        Index('idx_ca_user_status',   'user_id', 'status'),
    )


class CampaignGradeTable(Base):
    """Manual grades assigned by teachers to students for a campaign."""
    __tablename__ = 'campaign_grades'

    id          = Column(Integer,    primary_key=True, autoincrement=True)
    campaign_id = Column(String(64), nullable=False, index=True)
    student_id  = Column(String(64), nullable=False, index=True)
    graded_by   = Column(String(64), nullable=False)
    grade       = Column(String(16), nullable=True)   # A/B/C/D/F or Pass/Fail
    score       = Column(Integer,    nullable=True)   # 0-100
    feedback    = Column(Text,       nullable=True)
    graded_at   = Column(DateTime,   default=_now)

    __table_args__ = (
        Index('idx_cg_campaign_student', 'campaign_id', 'student_id', unique=True),
    )


# ============================================================
# Social: Friendships + Notifications
# ============================================================

class FriendshipTable(Base):
    __tablename__ = 'friendships'

    id          = Column(Integer,    primary_key=True, autoincrement=True)
    requester_id = Column(String(64), nullable=False, index=True)
    addressee_id = Column(String(64), nullable=False, index=True)
    # pending | accepted | declined | blocked
    status      = Column(String(16), nullable=False, default='pending', index=True)
    created_at  = Column(DateTime,   default=_now)
    updated_at  = Column(DateTime,   default=_now, onupdate=_now)

    __table_args__ = (
        UniqueConstraint('requester_id', 'addressee_id', name='uq_friendship_pair'),
        Index('idx_friendship_addressee_status', 'addressee_id', 'status'),
    )


class NotificationTable(Base):
    __tablename__ = 'notifications'

    id           = Column(Integer,    primary_key=True, autoincrement=True)
    notif_id     = Column(String(64), unique=True, nullable=False, index=True)
    user_id      = Column(String(64), nullable=False, index=True)   # recipient
    actor_id     = Column(String(64), nullable=True)                # who triggered it
    # friend_request | friend_accepted | friend_declined
    notif_type   = Column(String(32), nullable=False)
    message      = Column(String(256), nullable=False)
    read         = Column(Boolean,    default=False, index=True)
    ref_id       = Column(String(64), nullable=True)                # friendship id etc.
    created_at   = Column(DateTime,   default=_now, index=True)

    __table_args__ = (
        Index('idx_notif_user_read', 'user_id', 'read'),
    )


# ============================================================
# Co-op / Race Session Tables
# ============================================================

class CoopSessionTable(Base):
    __tablename__ = 'coop_sessions'

    id                 = Column(Integer,    primary_key=True, autoincrement=True)
    session_id         = Column(String(64), unique=True, nullable=False, index=True)
    machine_id         = Column(String(64), nullable=False)
    mode               = Column(String(8),  nullable=False)           # coop | race
    owner_id           = Column(String(64), nullable=False, index=True)
    partner_id         = Column(String(64), nullable=True,  index=True)
    status             = Column(String(16), nullable=False, default='pending')  # pending|active|completed|cancelled
    winner_id          = Column(String(64), nullable=True)

    owner_solve_time   = Column(Integer, nullable=True)
    partner_solve_time = Column(Integer, nullable=True)
    owner_hints        = Column(Integer, default=0)
    partner_hints      = Column(Integer, default=0)
    owner_attempts     = Column(Integer, default=0)
    partner_attempts   = Column(Integer, default=0)

    partner_machine_id = Column(String(64), nullable=True)   # race: partner's own machine

    created_at   = Column(DateTime, default=_now)
    started_at   = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        Index('idx_cs_owner',   'owner_id'),
        Index('idx_cs_partner', 'partner_id'),
    )


class CoopChatTable(Base):
    __tablename__ = 'coop_chat'

    id         = Column(Integer,    primary_key=True, autoincrement=True)
    session_id = Column(String(64), nullable=False, index=True)
    user_id    = Column(String(64), nullable=False)
    username   = Column(String(128), nullable=False)
    message    = Column(String(512), nullable=False)
    created_at = Column(DateTime,   default=_now)

    __table_args__ = (
        Index('idx_coop_chat_session_ts', 'session_id', 'created_at'),
    )


# ============================================================
# DatabaseManager
# ============================================================

class DatabaseManager:

    def __init__(self):
        # Avoid concurrent DDL on multi-worker startup.
        # Schema is managed by migrations in start.py.
        if _AUTO_CREATE_TABLES:
            Base.metadata.create_all(bind=engine)

    def _get_session(self) -> Session:
        return SessionLocal()

    # ----------------------------------------------------------
    # Transaction context manager  [FIX-R2]
    # ----------------------------------------------------------

    @contextmanager
    def transaction(self) -> Generator[Session, None, None]:
        """
        Yield a single SQLAlchemy session for multi-step operations
        that must succeed or fail atomically.

        Usage:
            with db.transaction() as session:
                db._some_op(session, ...)
                db._other_op(session, ...)
            # auto-committed or rolled back on exception
        """
        session = SessionLocal()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    # ----------------------------------------------------------
    # PRIVATE — Machine helpers (campaigns)
    # ----------------------------------------------------------

    def _insert_machines(
        self,
        session: Session,
        campaign_id: str,
        machines: List[Dict[str, Any]],
    ) -> None:
        for position, m in enumerate(machines):
            # Caller must supply 'flag' as plaintext; we hash it here.
            raw_flag = m.get('flag', '')
            row = CampaignMachineTable(
                campaign_id  = campaign_id,
                machine_id   = m['machine_id'],
                blueprint_id = m['blueprint_id'],
                variant      = m['variant'],
                difficulty   = m['difficulty'],
                flag_hash    = hash_flag(raw_flag),  # [FIX-C4]
                port         = m.get('port'),
                position     = position,
                created_at   = _now(),
            )
            session.add(row)

    def _fetch_machines(
        self, session: Session, campaign_id: str
    ) -> List[Dict[str, Any]]:
        rows = (
            session.query(CampaignMachineTable)
            .filter_by(campaign_id=campaign_id)
            .order_by(CampaignMachineTable.position)
            .all()
        )
        return [_machine_row_to_dict(r) for r in rows]

    def _fetch_machines_batch(
        self, session: Session, campaign_ids: List[str]
    ) -> Dict[str, List[Dict[str, Any]]]:
        """[FIX-P2] Load machines for many campaigns in one query."""
        if not campaign_ids:
            return {}
        rows = (
            session.query(CampaignMachineTable)
            .filter(CampaignMachineTable.campaign_id.in_(campaign_ids))
            .order_by(
                CampaignMachineTable.campaign_id,
                CampaignMachineTable.position,
            )
            .all()
        )
        result: Dict[str, List[Dict[str, Any]]] = {}
        for r in rows:
            result.setdefault(r.campaign_id, []).append(_machine_row_to_dict(r))
        return result

    def _attach_machines(
        self,
        session: Session,
        campaign_dict: Optional[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        if campaign_dict is None:
            return None
        campaign_dict['machines'] = self._fetch_machines(
            session, campaign_dict['campaign_id']
        )
        return campaign_dict

    # ----------------------------------------------------------
    # USER OPERATIONS
    # ----------------------------------------------------------

    def create_user(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        now = _now()
        user_data['created_at'] = now
        user_data['updated_at'] = now

        with self._get_session() as session:
            row = UserTable(
                user_id             = user_data['user_id'],
                username            = user_data['username'],
                email               = user_data['email'],
                phone               = user_data.get('phone'),
                password            = user_data.get('password', ''),
                full_name           = user_data.get('full_name', ''),
                role                = user_data.get('role', 'individual'),
                organization_id     = user_data.get('organization_id'),
                total_points        = user_data.get('total_points', 0),
                machines_solved     = user_data.get('machines_solved', 0),
                campaigns_completed = user_data.get('campaigns_completed', 0),
                current_streak      = user_data.get('current_streak', 0),
                longest_streak      = user_data.get('longest_streak', 0),
                preferences         = user_data.get('preferences', {}),
                created_at          = now,
                updated_at          = now,
                last_activity_at    = now,
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_user(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(user_id=user_id).first()
            return _row_to_dict(row)

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(email=email).first()
            return _row_to_dict(row)

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(username=username).first()
            return _row_to_dict(row)

    # ----------------------------------------------------------
    # LEGAL ACCEPTANCE OPERATIONS
    # ----------------------------------------------------------

    def upsert_user_legal_acceptance(
        self,
        user_id: str,
        doc_type: str = "terms",
        version: str = "v1",
        source: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._get_session() as session:
            row = (
                session.query(UserLegalAcceptanceTable)
                .filter_by(user_id=user_id, doc_type=doc_type)
                .first()
            )
            now = _now()
            if row is None:
                row = UserLegalAcceptanceTable(
                    user_id=user_id,
                    doc_type=doc_type,
                    version=version,
                    accepted_at=now,
                    source=source,
                    created_at=now,
                    updated_at=now,
                )
                session.add(row)
            else:
                row.version = version
                row.accepted_at = now
                row.source = source or row.source
                row.updated_at = now
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_user_legal_acceptance(
        self, user_id: str, doc_type: str = "terms"
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(UserLegalAcceptanceTable)
                .filter_by(user_id=user_id, doc_type=doc_type)
                .first()
            )
            return _row_to_dict(row)

    def search_users(self, query: str, limit: int = 10) -> List[Dict[str, Any]]:
        """Search users by username, email, or player tag (#XXXXXX → user_id prefix)."""
        if not query or len(query.strip()) < 2:
            return []

        q = query.strip()
        with self._get_session() as session:
            # Player tag search: #ABC123 → look for user_id starting with "user_abc123"
            if q.startswith("#"):
                tag_suffix = q[1:].lower()
                tag_term = f"user_{tag_suffix}%"
                rows = (
                    session.query(UserTable)
                    .filter(UserTable.user_id.ilike(tag_term))
                    .limit(limit)
                    .all()
                )
            else:
                search_term = f"%{q}%"
                rows = (
                    session.query(UserTable)
                    .filter(
                        (UserTable.username.ilike(search_term)) |
                        (UserTable.email.ilike(search_term))
                    )
                    .limit(limit)
                    .all()
                )
            return [_row_to_dict(r) for r in rows]

    def get_users_by_org(self, organization_id: str) -> List[Dict[str, Any]]:
        """Return all users in a given organization."""
        with self._get_session() as session:
            rows = (
                session.query(UserTable)
                .filter_by(organization_id=organization_id)
                .order_by(UserTable.created_at.desc())
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def update_user(self, user_id: str, update_data: Dict[str, Any]) -> bool:
        # Enforce writeable-column whitelist to prevent accidental password exposure
        safe = {k: v for k, v in update_data.items() if k in _USER_WRITABLE_COLS}
        if not safe:
            return False
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(user_id=user_id).first()
            if not row:
                return False
            for field, value in safe.items():
                setattr(row, field, value)
            row.updated_at = _now()
            session.commit()
            return True

    def update_last_activity(self, user_id: str) -> bool:
        """[FIX-S3] Call this on every game action (flag submit, hint use, etc.)."""
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(user_id=user_id).first()
            if not row:
                return False
            now = _now()
            row.last_activity_at = now
            row.updated_at       = now
            session.commit()
            return True

    def add_points(self, user_id: str, points: int) -> bool:
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(user_id=user_id).first()
            if not row:
                return False
            row.total_points     += points
            row.updated_at        = _now()
            row.last_activity_at  = _now()
            session.commit()
            return True

    def increment_solved(self, user_id: str) -> bool:
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(user_id=user_id).first()
            if not row:
                return False
            row.machines_solved  += 1
            row.updated_at        = _now()
            row.last_activity_at  = _now()
            session.commit()
            return True

    # ----------------------------------------------------------
    # TEACHER ↔ STUDENT OPERATIONS
    # ----------------------------------------------------------

    def create_teacher_student_link(self, teacher_id: str, student_id: str) -> bool:
        """Link a student to a teacher after CSV upload."""
        try:
            with self._get_session() as session:
                row = TeacherStudentTable(
                    teacher_id=teacher_id,
                    student_id=student_id,
                    created_at=_now(),
                )
                session.add(row)
                session.commit()
                return True
        except IntegrityError:
            return False  # already linked

    def get_teacher_students(self, teacher_id: str) -> List[Dict[str, Any]]:
        """Return all students linked to a teacher, with user details."""
        with self._get_session() as session:
            links = (
                session.query(TeacherStudentTable)
                .filter_by(teacher_id=teacher_id)
                .all()
            )
            student_ids = [l.student_id for l in links]
            if not student_ids:
                return []
            rows = (
                session.query(UserTable)
                .filter(UserTable.user_id.in_(student_ids))
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def get_teacher_student_count(self, teacher_id: str) -> int:
        with self._get_session() as session:
            return (
                session.query(TeacherStudentTable)
                .filter_by(teacher_id=teacher_id)
                .count()
            )

    def get_teacher_settings(self, teacher_id: str) -> Dict[str, Any]:
        """Get (or auto-create) teacher settings row."""
        with self._get_session() as session:
            row = session.query(TeacherSettingsTable).filter_by(teacher_id=teacher_id).first()
            if row is None:
                row = TeacherSettingsTable(
                    teacher_id=teacher_id,
                    max_students=30,
                    csv_uploaded=False,
                )
                session.add(row)
                session.commit()
                session.refresh(row)
            return _row_to_dict(row)

    def update_teacher_settings(
        self,
        teacher_id: str,
        update: Dict[str, Any],
        admin_id: Optional[str] = None,
    ) -> bool:
        with self._get_session() as session:
            row = session.query(TeacherSettingsTable).filter_by(teacher_id=teacher_id).first()
            if row is None:
                row = TeacherSettingsTable(teacher_id=teacher_id)
                session.add(row)
            for k, v in update.items():
                if hasattr(row, k):
                    setattr(row, k, v)
            if admin_id:
                row.updated_by = admin_id
            row.updated_at = _now()
            session.commit()
            return True

    # ----------------------------------------------------------
    # CAMPAIGN ASSIGNMENT OPERATIONS
    # ----------------------------------------------------------

    def create_campaign_assignments_batch(
        self,
        campaign_id: str,
        user_ids: List[str],
        assigned_by: str,
    ) -> List[Dict[str, Any]]:
        """Assign a campaign to multiple users in one call. Skips duplicates."""
        created = []
        with self._get_session() as session:
            for uid in user_ids:
                existing = (
                    session.query(CampaignAssignmentTable)
                    .filter_by(campaign_id=campaign_id, user_id=uid)
                    .first()
                )
                if existing:
                    created.append(_row_to_dict(existing))
                    continue
                row = CampaignAssignmentTable(
                    campaign_id=campaign_id,
                    user_id=uid,
                    assigned_by=assigned_by,
                    assigned_at=_now(),
                    status='pending',
                )
                session.add(row)
                try:
                    session.flush()
                    created.append(_row_to_dict(row))
                except IntegrityError:
                    session.rollback()
            session.commit()
        return created

    def get_campaign_assignment(self, campaign_id: str, user_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            return _row_to_dict(row)

    def get_campaign_assignments(self, campaign_id: str) -> List[Dict[str, Any]]:
        """All assignments for a campaign (teacher view)."""
        with self._get_session() as session:
            rows = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id)
                .all()
            )
            assignments = [_row_to_dict(r) for r in rows]
            # Enrich with user data
            user_ids = [a['user_id'] for a in assignments]
            if user_ids:
                users = session.query(UserTable).filter(UserTable.user_id.in_(user_ids)).all()
                user_map = {u.user_id: _row_to_dict(u) for u in users}
                for a in assignments:
                    u = user_map.get(a['user_id'], {})
                    a['username'] = u.get('username')
                    a['email'] = u.get('email')
                    a['full_name'] = u.get('full_name')
            return assignments

    def get_user_assigned_campaigns(self, user_id: str) -> List[Dict[str, Any]]:
        """All campaigns assigned to a specific user (student/friend view)."""
        with self._get_session() as session:
            rows = (
                session.query(CampaignAssignmentTable)
                .filter_by(user_id=user_id)
                .all()
            )
            result = []
            for a in rows:
                a_dict = _row_to_dict(a)
                campaign = self.get_campaign(a['campaign_id'])
                if campaign:
                    campaign['assignment'] = a_dict
                    result.append(campaign)
            return result

    def start_campaign_assignment(
        self,
        campaign_id: str,
        user_id: str,
        time_limit_minutes: int,
    ) -> Dict[str, Any]:
        """Mark an assignment as started and set the expiry timestamp."""
        from datetime import timedelta
        now = _now()
        expires = now + timedelta(minutes=time_limit_minutes)
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            if row:
                row.started_at = now
                row.expires_at = expires
                row.status = 'active'
                session.commit()
                session.refresh(row)
                return _row_to_dict(row)
            return {}

    def expire_campaign_assignment(self, campaign_id: str, user_id: str) -> bool:
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            if row:
                row.status = 'expired'
                session.commit()
                return True
            return False

    def complete_campaign_assignment(self, campaign_id: str, user_id: str) -> bool:
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            if row:
                row.status = 'completed'
                session.commit()
                return True
            return False

    def get_campaign_share_count(self, campaign_id: str) -> int:
        """Count how many users a campaign has been shared with."""
        with self._get_session() as session:
            return (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id)
                .count()
            )

    # ----------------------------------------------------------
    # CAMPAIGN GRADE OPERATIONS
    # ----------------------------------------------------------

    def upsert_campaign_grade(
        self,
        campaign_id: str,
        student_id: str,
        graded_by: str,
        grade: Optional[str] = None,
        score: Optional[int] = None,
        feedback: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Insert or update a grade record for a student in a campaign."""
        with self._get_session() as session:
            row = (
                session.query(CampaignGradeTable)
                .filter_by(campaign_id=campaign_id, student_id=student_id)
                .first()
            )
            if row is None:
                row = CampaignGradeTable(
                    campaign_id=campaign_id,
                    student_id=student_id,
                    graded_by=graded_by,
                )
                session.add(row)
            if grade is not None:
                row.grade = grade
            if score is not None:
                row.score = score
            if feedback is not None:
                row.feedback = feedback
            row.graded_by = graded_by
            row.graded_at = _now()
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_campaign_grades(self, campaign_id: str) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(CampaignGradeTable)
                .filter_by(campaign_id=campaign_id)
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    # ----------------------------------------------------------
    # CAMPAIGN PROGRESS (teacher view — all students)
    # ----------------------------------------------------------

    def get_campaign_progress_for_all_students(
        self, campaign_id: str
    ) -> List[Dict[str, Any]]:
        """Aggregate per-student progress for a campaign (instructor view)."""
        with self._get_session() as session:
            assignments = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id)
                .all()
            )
            if not assignments:
                return []

            # Load campaign machine count
            machine_rows = (
                session.query(CampaignMachineTable)
                .filter_by(campaign_id=campaign_id)
                .all()
            )
            total_machines = len(machine_rows)
            machine_pts = {m.machine_id: 100 for m in machine_rows}  # default 100 pts each

            # Load grades
            grades = (
                session.query(CampaignGradeTable)
                .filter_by(campaign_id=campaign_id)
                .all()
            )
            grade_map = {g.student_id: _row_to_dict(g) for g in grades}

            # Load progress rows for all users in the campaign
            user_ids = [a.user_id for a in assignments]
            progress_rows = (
                session.query(ProgressTable)
                .filter(
                    ProgressTable.user_id.in_(user_ids),
                    ProgressTable.campaign_id == campaign_id,
                )
                .all()
            ) if user_ids else []

            # Group progress by user
            from collections import defaultdict
            progress_by_user: Dict[str, list] = defaultdict(list)
            for p in progress_rows:
                progress_by_user[p.user_id].append(p)

            # Enrich with user data
            users = (
                session.query(UserTable)
                .filter(UserTable.user_id.in_(user_ids))
                .all()
            )
            user_map = {u.user_id: u for u in users}

            result = []
            for a in assignments:
                uid = a.user_id
                user = user_map.get(uid)
                p_rows = progress_by_user.get(uid, [])
                solved = sum(1 for p in p_rows if getattr(p, 'solved', False))
                pts = sum(getattr(p, 'points_earned', 0) for p in p_rows)
                pct = int((solved / total_machines * 100)) if total_machines else 0
                g = grade_map.get(uid, {})
                result.append({
                    'user_id':        uid,
                    'username':       user.username if user else uid,
                    'full_name':      user.full_name if user else '',
                    'email':          user.email if user else '',
                    'status':         a.status,
                    'started_at':     a.started_at,
                    'expires_at':     a.expires_at,
                    'machines_solved': solved,
                    'total_machines': total_machines,
                    'total_points':   pts,
                    'completion_pct': pct,
                    'grade':          g.get('grade'),
                    'score':          g.get('score'),
                    'feedback':       g.get('feedback'),
                })
            return result

    # ----------------------------------------------------------
    # ORG CAMPAIGNS (admin view)
    # ----------------------------------------------------------

    def get_org_campaigns(self, organization_id: str) -> List[Dict[str, Any]]:
        """All campaigns created by staff in an organization."""
        with self._get_session() as session:
            # Join on users who belong to the org
            staff_ids = [
                u.user_id for u in
                session.query(UserTable)
                .filter_by(organization_id=organization_id, role='enterprise_staff')
                .all()
            ]
            if not staff_ids:
                return []
            rows = (
                session.query(CampaignTable)
                .filter(CampaignTable.user_id.in_(staff_ids))
                .order_by(CampaignTable.created_at.desc())
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    # ----------------------------------------------------------
    # CAMPAIGN PROGRESS (individual — for CampaignDetail)
    # ----------------------------------------------------------

    def get_campaign_progress(
        self, user_id: str, campaign_id: str
    ) -> List[Dict[str, Any]]:
        """Per-machine progress for a single user in a campaign."""
        with self._get_session() as session:
            rows = (
                session.query(ProgressTable)
                .filter_by(user_id=user_id, campaign_id=campaign_id)
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def create_progress(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """Initialise a progress record for a user+machine in a campaign."""
        with self._get_session() as session:
            # Check if already exists
            existing = (
                session.query(ProgressTable)
                .filter_by(
                    user_id=data['user_id'],
                    machine_id=data['machine_id'],
                    campaign_id=data.get('campaign_id'),
                )
                .first()
            )
            if existing:
                return _row_to_dict(existing)
            row = ProgressTable(
                user_id=data['user_id'],
                machine_id=data['machine_id'],
                campaign_id=data.get('campaign_id'),
                solved=False,
                attempts=0,
                points_earned=0,
                started_at=_now(),
            )
            session.add(row)
            try:
                session.commit()
                session.refresh(row)
            except IntegrityError:
                session.rollback()
            return _row_to_dict(row)

    # ----------------------------------------------------------
    # GENERATED MACHINE FLAG HASH
    # ----------------------------------------------------------

    def get_generated_machine_flag_hash(self, machine_id: str) -> Optional[str]:
        """Retrieve the flag_hash for a generated machine."""
        with self._get_session() as session:
            row = (
                session.query(GeneratedMachineTable)
                .filter_by(machine_id=machine_id)
                .first()
            )
            return row.flag_hash if row else None

    # ----------------------------------------------------------
    # PASSWORD RESET TOKEN OPERATIONS
    # ----------------------------------------------------------

    def save_reset_token(self, token: str, email: str, expires_at: datetime) -> None:
        with self._get_session() as session:
            session.query(PasswordResetTokenTable).filter_by(email=email).delete()
            row = PasswordResetTokenTable(
                token=token, email=email,
                expires_at=expires_at, created_at=_now(),
            )
            session.add(row)
            session.commit()

    def get_reset_token(self, token: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(PasswordResetTokenTable).filter_by(token=token).first()
            return _row_to_dict(row)

    def delete_reset_token(self, token: str) -> None:
        with self._get_session() as session:
            session.query(PasswordResetTokenTable).filter_by(token=token).delete()
            session.commit()

    # ----------------------------------------------------------
    # PENDING REGISTRATION / OTP OPERATIONS
    # ----------------------------------------------------------

    def create_pending_registration(self, data: Dict[str, Any]) -> Dict[str, Any]:
        with self._get_session() as session:
            session.query(PendingRegistrationTable).filter_by(email=data['email']).delete()
            row = PendingRegistrationTable(
                username   = data['username'],
                full_name  = data.get('full_name', ''),
                email      = data['email'],
                phone      = data.get('phone'),
                password   = data['password'],   # must be pre-hashed by caller
                role       = data.get('role', 'individual'),
                otp        = data['otp'],
                attempts   = 0,
                expires_at = data['expires_at'],
                created_at = _now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_pending_registration(self, email: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(PendingRegistrationTable).filter_by(email=email).first()
            return _row_to_dict(row)

    def increment_otp_attempts(self, email: str) -> int:
        with self._get_session() as session:
            row = session.query(PendingRegistrationTable).filter_by(email=email).first()
            if not row:
                return 0
            row.attempts += 1
            session.commit()
            return row.attempts

    def delete_pending_registration(self, email: str) -> None:
        with self._get_session() as session:
            session.query(PendingRegistrationTable).filter_by(email=email).delete()
            session.commit()

    # ----------------------------------------------------------
    # CLEANUP OPERATIONS
    # ----------------------------------------------------------

    def cleanup_expired_tokens(self) -> int:
        with self._get_session() as session:
            count = (
                session.query(PasswordResetTokenTable)
                .filter(PasswordResetTokenTable.expires_at < _now())
                .delete(synchronize_session=False)
            )
            session.commit()
            return count

    def cleanup_expired_registrations(self) -> int:
        with self._get_session() as session:
            count = (
                session.query(PendingRegistrationTable)
                .filter(PendingRegistrationTable.expires_at < _now())
                .delete(synchronize_session=False)
            )
            session.commit()
            return count

    # ----------------------------------------------------------
    # SESSION OPERATIONS
    # ----------------------------------------------------------

    def create_session(self, session_data: Dict[str, Any]) -> Dict[str, Any]:
        with self._get_session() as session:
            now = _now()
            row = SessionTable(
                session_id      = session_data['session_id'],
                user_id         = session_data['user_id'],
                ip_address      = session_data.get('ip_address'),
                user_agent      = session_data.get('user_agent'),
                flags_submitted = 0,
                hints_requested = 0,
                started_at      = now,
                last_activity   = now,
                ended_at        = None,
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            result = _row_to_dict(row)
            result['machines_visited'] = []
            return result

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(SessionTable).filter_by(session_id=session_id).first()
            if not row:
                return None
            result = _row_to_dict(row)
            result['machines_visited'] = self._fetch_machines_visited(session, session_id)
            return result

    def get_user_sessions(self, user_id: str, limit: int = 20) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(SessionTable)
                .filter_by(user_id=user_id)
                .order_by(SessionTable.started_at.desc())
                .limit(limit)
                .all()
            )
            results = []
            for row in rows:
                d = _row_to_dict(row)
                d['machines_visited'] = self._fetch_machines_visited(session, row.session_id)
                results.append(d)
            return results

    def update_session_activity(self, session_id: str) -> bool:
        with self._get_session() as session:
            row = session.query(SessionTable).filter_by(session_id=session_id).first()
            if not row:
                return False
            row.last_activity = _now()
            session.commit()
            return True

    def end_session(self, session_id: str) -> bool:
        with self._get_session() as session:
            row = session.query(SessionTable).filter_by(session_id=session_id).first()
            if not row:
                return False
            now = _now()
            row.ended_at      = now
            row.last_activity = now
            session.commit()
            return True

    def record_session_flag_submission(self, session_id: str) -> bool:
        with self._get_session() as session:
            row = session.query(SessionTable).filter_by(session_id=session_id).first()
            if not row:
                return False
            row.flags_submitted += 1
            row.last_activity    = _now()
            session.commit()
            return True

    def record_session_hint(self, session_id: str) -> bool:
        with self._get_session() as session:
            row = session.query(SessionTable).filter_by(session_id=session_id).first()
            if not row:
                return False
            row.hints_requested += 1
            row.last_activity    = _now()
            session.commit()
            return True

    # ----------------------------------------------------------
    # PRIVATE — Session machine visit helpers
    # ----------------------------------------------------------

    def _fetch_machines_visited(
        self, session: Session, session_id: str
    ) -> List[str]:
        rows = (
            session.query(SessionMachineVisitTable)
            .filter_by(session_id=session_id)
            .order_by(SessionMachineVisitTable.visited_at)
            .all()
        )
        return [r.machine_id for r in rows]

    def add_machine_visit(self, session_id: str, machine_id: str) -> bool:
        with self._get_session() as session:
            try:
                visit_row = SessionMachineVisitTable(
                    session_id = session_id,
                    machine_id = machine_id,
                    visited_at = _now(),
                )
                session.add(visit_row)
                session.commit()
            except IntegrityError:
                session.rollback()

            session_row = session.query(SessionTable).filter_by(session_id=session_id).first()
            if session_row:
                session_row.last_activity = _now()
                session.commit()

            return True

    def get_machines_visited(self, session_id: str) -> List[str]:
        with self._get_session() as session:
            return self._fetch_machines_visited(session, session_id)

    def get_sessions_for_machine(self, machine_id: str) -> List[str]:
        with self._get_session() as session:
            rows = (
                session.query(SessionMachineVisitTable)
                .filter_by(machine_id=machine_id)
                .order_by(SessionMachineVisitTable.visited_at.desc())
                .all()
            )
            return [r.session_id for r in rows]

    # ----------------------------------------------------------
    # CAMPAIGN OPERATIONS
    # ----------------------------------------------------------

    def create_campaign(self, campaign_data: Dict[str, Any]) -> Dict[str, Any]:
        campaign_data.setdefault(
            'campaign_name',
            f"Campaign {campaign_data.get('campaign_id', 'Unknown')}",
        )
        campaign_data.setdefault('status', 'active')
        campaign_data['created_at'] = _now()

        machines = campaign_data.get('machines', [])

        with self._get_session() as session:
            row = CampaignTable(
                campaign_id        = campaign_data['campaign_id'],
                campaign_name      = campaign_data['campaign_name'],
                user_id            = campaign_data['user_id'],
                difficulty         = campaign_data['difficulty'],
                machine_count      = campaign_data['machine_count'],
                status             = campaign_data['status'],
                machines_solved    = campaign_data.get('machines_solved', 0),
                total_points       = campaign_data.get('total_points', 0),
                time_limit_minutes = campaign_data.get('time_limit_minutes', 30),
                created_by_role    = campaign_data.get('created_by_role', 'individual'),
                organization_id    = campaign_data.get('organization_id'),
                max_shares         = campaign_data.get('max_shares', 5),
                created_at         = campaign_data['created_at'],
            )
            session.add(row)
            session.flush()
            self._insert_machines(session, campaign_data['campaign_id'], machines)
            session.commit()
            session.refresh(row)

            result = _row_to_dict(row)
            result['machines'] = [
                {k: v for k, v in m.items() if k != 'flag'}  # never return plaintext flag
                for m in machines
            ]
            return result

    def get_campaign(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(CampaignTable)
                .filter_by(campaign_id=campaign_id)
                .filter(CampaignTable.deleted_at.is_(None))  # [FIX-R1]
                .first()
            )
            campaign = _row_to_dict(row)
            return self._attach_machines(session, campaign)

    def get_user_campaigns(self, user_id: str) -> List[Dict[str, Any]]:
        """[FIX-P2] Single batched query for all campaign machines."""
        with self._get_session() as session:
            rows = (
                session.query(CampaignTable)
                .filter_by(user_id=user_id)
                .filter(CampaignTable.deleted_at.is_(None))  # [FIX-R1]
                .order_by(CampaignTable.created_at.desc())
                .all()
            )
            if not rows:
                return []

            campaign_ids = [r.campaign_id for r in rows]
            machines_map = self._fetch_machines_batch(session, campaign_ids)

            campaigns = []
            for row in rows:
                d = _row_to_dict(row)
                d['machines'] = machines_map.get(row.campaign_id, [])
                campaigns.append(d)
            return campaigns

    def update_campaign_name(self, campaign_id: str, new_name: str) -> bool:
        with self._get_session() as session:
            row = (
                session.query(CampaignTable)
                .filter_by(campaign_id=campaign_id)
                .filter(CampaignTable.deleted_at.is_(None))
                .first()
            )
            if not row:
                return False
            row.campaign_name = new_name
            session.commit()
            return True

    def update_campaign_progress(
        self, campaign_id: str, solved_count: int, points: int
    ) -> bool:
        with self._get_session() as session:
            row = (
                session.query(CampaignTable)
                .filter_by(campaign_id=campaign_id)
                .filter(CampaignTable.deleted_at.is_(None))
                .first()
            )
            if not row:
                return False
            row.machines_solved = solved_count
            row.total_points    = points
            session.commit()
            return True

    def update_machine_port(
        self, campaign_id: str, machine_id: str, port: int
    ) -> bool:
        with self._get_session() as session:
            row = (
                session.query(CampaignMachineTable)
                .filter_by(campaign_id=campaign_id, machine_id=machine_id)
                .first()
            )
            if not row:
                return False
            row.port = port
            session.commit()
            return True

    def complete_campaign(self, campaign_id: str) -> bool:
        """
        [FIX-C2] Campaign status update and user counter increment now
        happen inside a single transaction. Previously two separate commits
        could leave state inconsistent if the process crashed between them.
        """
        with self._get_session() as session:
            campaign_row = (
                session.query(CampaignTable)
                .filter_by(campaign_id=campaign_id)
                .filter(CampaignTable.deleted_at.is_(None))
                .first()
            )
            if not campaign_row:
                return False

            campaign_row.status       = 'completed'
            campaign_row.completed_at = _now()

            user_row = (
                session.query(UserTable)
                .filter_by(user_id=campaign_row.user_id)
                .first()
            )
            if user_row:
                user_row.campaigns_completed += 1
                user_row.last_activity_at     = _now()  # [FIX-S3]
                user_row.updated_at           = _now()

            session.commit()  # single commit covers both tables [FIX-C2]
            return True

    def delete_campaign(self, campaign_id: str) -> bool:
        """[FIX-R1] Soft delete — sets deleted_at, keeps the audit trail."""
        with self._get_session() as session:
            row = (
                session.query(CampaignTable)
                .filter_by(campaign_id=campaign_id)
                .filter(CampaignTable.deleted_at.is_(None))
                .first()
            )
            if not row:
                return False
            row.deleted_at = _now()
            session.commit()
            return True

    def hard_delete_campaign(self, campaign_id: str) -> bool:
        """
        Permanently remove a campaign and all its machines (via CASCADE).
        Reserved for admin/cleanup use only — prefer delete_campaign() for
        normal operations.
        """
        with self._get_session() as session:
            row = session.query(CampaignTable).filter_by(campaign_id=campaign_id).first()
            if not row:
                return False
            session.delete(row)
            session.commit()
            return True

    def search_campaigns(
        self, user_id: str, search_term: str
    ) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(CampaignTable)
                .filter(
                    CampaignTable.user_id      == user_id,
                    CampaignTable.deleted_at.is_(None),  # [FIX-R1]
                    CampaignTable.campaign_name.ilike(f'%{search_term}%'),
                )
                .order_by(CampaignTable.created_at.desc())
                .all()
            )
            if not rows:
                return []
            campaign_ids = [r.campaign_id for r in rows]
            machines_map = self._fetch_machines_batch(session, campaign_ids)
            campaigns = []
            for row in rows:
                d = _row_to_dict(row)
                d['machines'] = machines_map.get(row.campaign_id, [])
                campaigns.append(d)
            return campaigns

    def get_campaign_statistics(
        self, campaign_id: str
    ) -> Optional[Dict[str, Any]]:
        campaign = self.get_campaign(campaign_id)
        if not campaign:
            return None

        progress_list  = self.get_campaign_progress(campaign['user_id'], campaign_id)
        total_attempts = sum(p.get('attempts', 0) for p in progress_list)
        solved_count   = sum(1 for p in progress_list if p.get('solved', False))
        total_points   = sum(p.get('points_earned', 0) for p in progress_list)
        machine_count  = campaign.get('machine_count', 1)

        return {
            'campaign_id':           campaign_id,
            'campaign_name':         campaign.get('campaign_name', 'Unknown'),
            'total_machines':        machine_count,
            'solved_machines':       solved_count,
            'total_attempts':        total_attempts,
            'total_points':          total_points,
            'completion_percentage': (
                (solved_count / machine_count * 100) if machine_count > 0 else 0
            ),
            'status':     campaign.get('status', 'active'),
            'created_at': campaign.get('created_at'),
        }

    # ----------------------------------------------------------
    # PROGRESS OPERATIONS
    # ----------------------------------------------------------

    def create_progress(self, progress_data: Dict[str, Any]) -> Dict[str, Any]:
        with self._get_session() as session:
            row = ProgressTable(
                user_id     = progress_data['user_id'],
                machine_id  = progress_data['machine_id'],
                campaign_id = progress_data['campaign_id'],
                started_at  = _now(),
                solved      = False,
                attempts    = 0,
            )
            try:
                session.add(row)
                session.commit()
                session.refresh(row)
            except IntegrityError:
                session.rollback()
                row = session.query(ProgressTable).filter_by(
                    user_id     = progress_data['user_id'],
                    machine_id  = progress_data['machine_id'],
                    campaign_id = progress_data['campaign_id'],
                ).first()
            return _row_to_dict(row)

    def get_progress(
        self,
        user_id: str,
        machine_id: str,
        campaign_id: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            q = session.query(ProgressTable).filter_by(
                user_id=user_id, machine_id=machine_id,
            )
            if campaign_id:
                q = q.filter_by(campaign_id=campaign_id)
            return _row_to_dict(q.first())

    def increment_attempts(
        self,
        user_id: str,
        machine_id: str,
        campaign_id: Optional[str] = None,
    ) -> bool:
        with self._get_session() as session:
            q = session.query(ProgressTable).filter_by(
                user_id=user_id, machine_id=machine_id,
            )
            if campaign_id:
                q = q.filter_by(campaign_id=campaign_id)
            row = q.first()
            if not row:
                return False
            row.attempts += 1
            session.commit()
            return True

    def mark_solved(
        self,
        user_id: str,
        machine_id: str,
        points: int,
        solve_time: int,
        campaign_id: Optional[str] = None,
    ) -> bool:
        with self._get_session() as session:
            q = session.query(ProgressTable).filter_by(
                user_id=user_id, machine_id=machine_id,
            )
            if campaign_id:
                q = q.filter_by(campaign_id=campaign_id)
            row = q.first()
            if not row:
                return False
            row.solved        = True
            row.points_earned = points
            row.solve_time    = solve_time
            row.completed_at  = _now()
            session.commit()
            return True

    def get_flag_hash_for_machine(
        self, campaign_id: str, machine_id: str
    ) -> Optional[str]:
        """
        Return the stored HMAC-SHA256 flag_hash for a specific machine in a
        specific campaign.  Used exclusively by the flag-submission route so
        it can call verify_flag() without the hash ever leaving the server.
        Returns None if the (campaign_id, machine_id) pair does not exist.
        """
        with self._get_session() as session:
            row = (
                session.query(CampaignMachineTable.flag_hash)
                .filter_by(campaign_id=campaign_id, machine_id=machine_id)
                .first()
            )
            return row.flag_hash if row else None

    def get_generated_machine_flag_hash(self, machine_id: str) -> Optional[str]:
        """
        Return the flag_hash for a standalone generated machine (VulnForge
        pipeline).  Used by the flag-submission route as a fallback when
        the machine is not inside a campaign.
        Returns None if the machine does not exist or has no flag.
        """
        with self._get_session() as session:
            row = (
                session.query(GeneratedMachineTable.flag_hash)
                .filter_by(machine_id=machine_id)
                .filter(GeneratedMachineTable.deleted_at.is_(None))
                .first()
            )
            return row.flag_hash if row else None

    def get_campaign_progress(
        self, user_id: str, campaign_id: str
    ) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = session.query(ProgressTable).filter_by(
                user_id=user_id, campaign_id=campaign_id,
            ).all()
            return [_row_to_dict(r) for r in rows]

    # ----------------------------------------------------------
    # SUBMISSIONS
    # ----------------------------------------------------------

    def record_submission(
        self, submission_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        with self._get_session() as session:
            row = SubmissionTable(
                submission_id  = submission_data['submission_id'],
                user_id        = submission_data['user_id'],
                machine_id     = submission_data['machine_id'],
                campaign_id    = submission_data['campaign_id'],
                submitted_flag = submission_data['submitted_flag'],
                correct        = submission_data['correct'],
                points_awarded = submission_data.get('points_awarded', 0),
                ip_address     = submission_data.get('ip_address'),
                user_agent     = submission_data.get('user_agent'),
                submitted_at   = _now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_user_submissions(
        self, user_id: str, limit: int = 50
    ) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(SubmissionTable)
                .filter_by(user_id=user_id)
                .order_by(SubmissionTable.submitted_at.desc())
                .limit(limit)
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def get_user_solves(
        self, user_id: str, limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Return only correct submissions (solved machines) for a user."""
        with self._get_session() as session:
            rows = (
                session.query(SubmissionTable)
                .filter_by(user_id=user_id, correct=True)
                .order_by(SubmissionTable.submitted_at.desc())
                .limit(limit)
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def get_recent_solves(self, limit: int = 2000) -> List[Dict[str, Any]]:
        """Return most recent correct submissions across all users (for trend scoring)."""
        with self._get_session() as session:
            rows = (
                session.query(SubmissionTable)
                .filter_by(correct=True)
                .order_by(SubmissionTable.submitted_at.desc())
                .limit(limit)
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    # ----------------------------------------------------------
    # LEADERBOARD
    # ----------------------------------------------------------

    def get_leaderboard(self, limit: int = 100, timeframe: str = 'all_time') -> List[Dict[str, Any]]:
        with self._get_session() as session:
            # Only users who have at least one submission
            subquery = (
                session.query(SubmissionTable.user_id)
                .distinct()
                .subquery()
            )

            query = session.query(UserTable).join(
                subquery, UserTable.user_id == subquery.c.user_id
            )

            if timeframe == 'weekly':
                cutoff = _now() - timedelta(days=7)
                query  = query.filter(UserTable.last_activity_at >= cutoff)
            elif timeframe == 'monthly':
                cutoff = _now() - timedelta(days=30)
                query  = query.filter(UserTable.last_activity_at >= cutoff)

            rows = (
                query
                .order_by(UserTable.total_points.desc())
                .limit(limit)
                .all()
            )

            result = []
            for idx, row in enumerate(rows, 1):
                d = _row_to_dict(row)
                d['rank'] = idx
                d.pop('password', None)
                result.append(d)
            return result

    def get_user_rank(self, user_id: str) -> Optional[int]:
        user = self.get_user(user_id)
        if not user:
            return None
        with self._get_session() as session:
            count = session.query(UserTable).filter(
                UserTable.total_points > user['total_points']
            ).count()
            return count + 1

    # ----------------------------------------------------------
    # PLATFORM STATS
    # ----------------------------------------------------------

    def get_platform_stats(self) -> Dict[str, Any]:
        """
        [FIX-P1] Average session duration computed via SQL TIMESTAMPDIFF —
        no longer fetches every ended session row into Python.
        """
        with self._get_session() as session:
            now      = _now()
            day_ago  = now - timedelta(hours=24)
            week_ago = now - timedelta(days=7)

            total_users        = session.query(UserTable).count()
            active_users_today = session.query(UserTable).filter(
                UserTable.last_activity_at >= day_ago  # [FIX-S3]
            ).count()
            active_users_week  = session.query(UserTable).filter(
                UserTable.last_activity_at >= week_ago
            ).count()

            total_campaigns     = session.query(CampaignTable).filter(
                CampaignTable.deleted_at.is_(None)
            ).count()
            active_campaigns    = session.query(CampaignTable).filter_by(
                status='active'
            ).filter(CampaignTable.deleted_at.is_(None)).count()
            completed_campaigns = session.query(CampaignTable).filter_by(
                status='completed'
            ).filter(CampaignTable.deleted_at.is_(None)).count()

            total_machines   = session.query(GeneratedMachineTable).filter(
                GeneratedMachineTable.deleted_at.is_(None)
            ).count()
            total_solves     = session.query(ProgressTable).filter_by(solved=True).count()
            total_flags      = session.query(SubmissionTable).count()
            total_hints_used = session.query(HintUsageTable).count()

            # [FIX-P1] Single SQL aggregate — no Python loop over all rows
            avg_session_time = session.query(
                func.avg(
                    func.timestampdiff(
                        text('SECOND'),
                        SessionTable.started_at,
                        SessionTable.ended_at,
                    )
                )
            ).filter(SessionTable.ended_at.isnot(None)).scalar() or 0.0

            return {
                'total_users':           total_users,
                'active_users_today':    active_users_today,
                'active_users_week':     active_users_week,
                'total_campaigns':       total_campaigns,
                'active_campaigns':      active_campaigns,
                'completed_campaigns':   completed_campaigns,
                'total_machines':        total_machines,
                'total_solves':          total_solves,
                'average_session_time':  float(avg_session_time),
                'total_flags_submitted': total_flags,
                'total_hints_used':      total_hints_used,
                'last_updated':          now,
            }

    # ----------------------------------------------------------
    # MACHINE STATS
    # ----------------------------------------------------------

    def get_machine_stats(self, machine_id: str) -> Dict[str, Any]:
        """
        [FIX-C1] total_attempts now sums ProgressTable.attempts (the actual
        flag-submission counter) instead of counting rows.
        [FIX-C1] All aggregates pushed to a single SQL query — no full-table
        Python loops.
        """
        with self._get_session() as session:
            stats = session.query(
                func.sum(ProgressTable.attempts).label('total_attempts'),
                func.sum(
                    func.cast(ProgressTable.solved, Integer)
                ).label('unique_solvers'),
                func.min(ProgressTable.solve_time).label('fastest_solve_time'),
                func.avg(ProgressTable.solve_time).label('average_solve_time'),
                func.avg(ProgressTable.hints_used).label('average_hints_used'),
            ).filter(ProgressTable.machine_id == machine_id).one()

            total_attempts = int(stats.total_attempts or 0)
            unique_solvers = int(stats.unique_solvers or 0)
            solve_rate     = (
                unique_solvers / total_attempts if total_attempts > 0 else 0.0
            )

            return {
                'machine_id':          machine_id,
                'total_attempts':      total_attempts,
                'unique_solvers':      unique_solvers,
                'solve_rate':          solve_rate,
                'average_solve_time':  (
                    float(stats.average_solve_time)
                    if stats.average_solve_time is not None else None
                ),
                'fastest_solve_time':  (
                    int(stats.fastest_solve_time)
                    if stats.fastest_solve_time is not None else None
                ),
                'average_hints_used':  float(stats.average_hints_used or 0.0),
            }

    # ----------------------------------------------------------
    # GENERATED MACHINE OPERATIONS (VulnForge pipeline)
    # ----------------------------------------------------------

    def register_generated_machine(self, data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Called by bridge.py the moment a machine is ready.
        'flag_content' in data must be the raw flag text — we hash it here
        and never store the plaintext. [FIX-C4]
        """
        with self._get_session() as session:
            now       = _now()
            raw_flag  = data.get('flag_content') or ''
            expires_at = data.get("expires_at")  # None = no expiry
            row = GeneratedMachineTable(
                machine_id     = data['machine_id'],
                job_id         = data['job_id'],
                user_id        = data.get('user_id'),
                cve_id         = data['cve_id'],
                difficulty     = data.get('difficulty', 'medium'),
                port           = data.get('port'),
                access_url     = data.get('access_url'),
                machine_dir    = data['machine_dir'],
                service_name   = data.get('service_name'),
                flag_location  = data.get('flag_location'),
                flag_hash      = hash_flag(raw_flag) if raw_flag else None,  # [FIX-C4]
                access_profile = data.get('access_profile'),
                writeup_md     = data.get('writeup_md') or None,
                status         = data.get('validation_status', 'ready') if data.get('validation_status') in ('validation_failed', 'skipped') else 'ready',
                created_at     = now,
                ready_at       = now,
                expires_at     = expires_at,
            )
            try:
                session.add(row)
                session.commit()
                session.refresh(row)
            except IntegrityError:
                session.rollback()
                row = session.query(GeneratedMachineTable).filter_by(
                    machine_id=data['machine_id']
                ).first()
            return _row_to_dict(row)

    def get_generated_machine(self, machine_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(GeneratedMachineTable).filter_by(
                machine_id=machine_id
            ).filter(GeneratedMachineTable.deleted_at.is_(None)).first()
            return _row_to_dict(row)

    def get_generated_machine_by_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(GeneratedMachineTable).filter_by(
                job_id=job_id
            ).filter(GeneratedMachineTable.deleted_at.is_(None)).first()
            return _row_to_dict(row)

    def list_generated_machines(
        self,
        user_id: Optional[str] = None,
        status: Optional[str]  = None,
        limit: int             = 100,
    ) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            q = session.query(GeneratedMachineTable).filter(
                GeneratedMachineTable.deleted_at.is_(None)  # [FIX-R1]
            )
            if user_id:
                q = q.filter_by(user_id=user_id)
            if status:
                q = q.filter_by(status=status)
            rows = q.order_by(GeneratedMachineTable.created_at.desc()).limit(limit).all()
            results = [_row_to_dict(r) for r in rows]
            # Strip flag_hash from API-facing responses [FIX-C4]
            for r in results:
                r.pop('flag_hash', None)
            return results

    def update_generated_machine_status(self, machine_id: str, status: str) -> bool:
        with self._get_session() as session:
            row = session.query(GeneratedMachineTable).filter_by(
                machine_id=machine_id
            ).first()
            if not row:
                return False
            row.status = status
            session.commit()
            return True

    def get_campaign_id_for_machine(self, machine_id: str) -> Optional[str]:
        """Return the campaign_id for a machine, or None if not in any campaign."""
        with self._get_session() as session:
            row = session.query(CampaignMachineTable).filter_by(
                machine_id=machine_id
            ).first()
            return row.campaign_id if row else None

    def extend_generated_machine_expiry(
        self,
        machine_id: str,
        *,
        hours: int = 1,
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(GeneratedMachineTable)
                .filter_by(machine_id=machine_id)
                .filter(GeneratedMachineTable.deleted_at.is_(None))
                .first()
            )
            if not row:
                return None
            now_naive = datetime.utcnow()
            base = row.expires_at or now_naive
            # expires_at from MySQL is naive; compare with naive utcnow
            if base.tzinfo is not None:
                base = base.replace(tzinfo=None)
            if base < now_naive:
                base = now_naive
            row.expires_at = base + timedelta(hours=max(1, int(hours)))
            row.last_extended_at = _now()
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def list_expired_generated_machines(self, now: Optional[datetime] = None, limit: int = 100) -> List[Dict[str, Any]]:
        now = now or _now()
        with self._get_session() as session:
            rows = (
                session.query(GeneratedMachineTable)
                .filter(GeneratedMachineTable.deleted_at.is_(None))
                .filter(GeneratedMachineTable.expires_at.isnot(None))
                .filter(GeneratedMachineTable.expires_at <= now)
                .order_by(GeneratedMachineTable.expires_at.asc())
                .limit(limit)
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def delete_generated_machine(self, machine_id: str) -> bool:
        """[FIX-R1] Soft delete."""
        with self._get_session() as session:
            row = session.query(GeneratedMachineTable).filter_by(
                machine_id=machine_id
            ).filter(GeneratedMachineTable.deleted_at.is_(None)).first()
            if not row:
                return False
            row.deleted_at = _now()
            session.commit()
            return True

    def hard_delete_generated_machine(self, machine_id: str) -> bool:
        """Permanent removal — admin/cleanup use only."""
        with self._get_session() as session:
            row = session.query(GeneratedMachineTable).filter_by(
                machine_id=machine_id
            ).first()
            if not row:
                return False
            session.delete(row)
            session.commit()
            return True

    def count_user_active_machines(self, user_id: str) -> int:
        """Count non-deleted machines owned by a user."""
        with self._get_session() as session:
            return (
                session.query(GeneratedMachineTable)
                .filter_by(user_id=user_id)
                .filter(GeneratedMachineTable.deleted_at.is_(None))
                .count()
            )

    def get_user_latest_machine_created_at(self, user_id: str):
        """Return the created_at datetime of the user's most recent machine, or None."""
        with self._get_session() as session:
            row = (
                session.query(GeneratedMachineTable.created_at)
                .filter_by(user_id=user_id)
                .filter(GeneratedMachineTable.deleted_at.is_(None))
                .order_by(GeneratedMachineTable.created_at.desc())
                .first()
            )
            return row.created_at if row else None

    # ----------------------------------------------------------
    # BILLING / SUBSCRIPTION OPERATIONS
    # ----------------------------------------------------------

    def get_user_subscription(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(UserSubscriptionTable).filter_by(user_id=user_id).first()
            return _row_to_dict(row)

    def get_subscription_by_paddle_subscription_id(
        self, paddle_subscription_id: str
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(UserSubscriptionTable)
                .filter_by(paddle_subscription_id=paddle_subscription_id)
                .first()
            )
            return _row_to_dict(row)

    def get_subscription_by_customer_id(
        self, paddle_customer_id: str
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(UserSubscriptionTable)
                .filter_by(paddle_customer_id=paddle_customer_id)
                .first()
            )
            return _row_to_dict(row)

    def upsert_user_subscription(
        self,
        user_id: str,
        *,
        plan_code: str,
        status: str,
        monthly_token_limit: int,
        paddle_customer_id: Optional[str] = None,
        paddle_subscription_id: Optional[str] = None,
        paddle_price_id: Optional[str] = None,
        cancel_at_period_end: Optional[bool] = None,
        current_period_start: Optional[datetime] = None,
        current_period_end: Optional[datetime] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self._get_session() as session:
            row = session.query(UserSubscriptionTable).filter_by(user_id=user_id).first()
            now = _now()
            if row is None:
                row = UserSubscriptionTable(
                    user_id=user_id,
                    plan_code=plan_code,
                    status=status,
                    monthly_token_limit=max(0, int(monthly_token_limit)),
                    paddle_customer_id=paddle_customer_id,
                    paddle_subscription_id=paddle_subscription_id,
                    paddle_price_id=paddle_price_id,
                    cancel_at_period_end=bool(cancel_at_period_end) if cancel_at_period_end is not None else False,
                    current_period_start=current_period_start,
                    current_period_end=current_period_end,
                    billing_metadata=metadata or {},
                    created_at=now,
                    updated_at=now,
                )
                session.add(row)
            else:
                row.plan_code = plan_code
                row.status = status
                row.monthly_token_limit = max(0, int(monthly_token_limit))
                if paddle_customer_id is not None:
                    row.paddle_customer_id = paddle_customer_id
                if paddle_subscription_id is not None:
                    row.paddle_subscription_id = paddle_subscription_id
                if paddle_price_id is not None:
                    row.paddle_price_id = paddle_price_id
                if cancel_at_period_end is not None:
                    row.cancel_at_period_end = bool(cancel_at_period_end)
                if current_period_start is not None:
                    row.current_period_start = current_period_start
                if current_period_end is not None:
                    row.current_period_end = current_period_end
                if metadata is not None:
                    row.billing_metadata = metadata
                row.updated_at = now
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def save_billing_webhook_event(
        self,
        event_id: str,
        event_type: str,
        payload: Dict[str, Any],
        status: str = "received",
    ) -> bool:
        with self._get_session() as session:
            row = BillingWebhookEventTable(
                event_id=event_id,
                event_type=event_type,
                payload=payload or {},
                status=status,
                received_at=_now(),
            )
            try:
                session.add(row)
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
                return False

    def mark_billing_webhook_event(self, event_id: str, status: str) -> bool:
        with self._get_session() as session:
            row = session.query(BillingWebhookEventTable).filter_by(event_id=event_id).first()
            if not row:
                return False
            row.status = status
            row.processed_at = _now()
            session.commit()
            return True

    def create_billing_payment_request(
        self,
        *,
        request_id: str,
        user_id: str,
        target_plan_code: str,
        amount_usd: float,
        currency: str,
        reference_code: str,
        status: str = "awaiting_payment",
        expires_at: Optional[datetime] = None,
        payee_details: Optional[Dict[str, Any]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self._get_session() as session:
            row = BillingPaymentRequestTable(
                request_id=request_id,
                user_id=user_id,
                target_plan_code=target_plan_code,
                amount_usd=float(amount_usd or 0),
                currency=str(currency or "USD").upper(),
                reference_code=reference_code,
                status=status,
                expires_at=expires_at,
                payee_details=payee_details or {},
                payment_metadata=metadata or {},
                created_at=_now(),
                updated_at=_now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def add_billing_payment_request_event(
        self,
        *,
        request_id: str,
        event_type: str,
        actor_user_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> bool:
        with self._get_session() as session:
            row = BillingPaymentRequestEventTable(
                request_id=request_id,
                actor_user_id=actor_user_id,
                event_type=event_type,
                details=details or {},
                created_at=_now(),
            )
            session.add(row)
            session.commit()
            return True

    def get_billing_payment_request(self, request_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(BillingPaymentRequestTable).filter_by(request_id=request_id).first()
            return _row_to_dict(row)

    def get_billing_payment_request_events(self, request_id: str) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(BillingPaymentRequestEventTable)
                .filter_by(request_id=request_id)
                .order_by(BillingPaymentRequestEventTable.created_at.asc())
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def get_user_active_billing_payment_request(
        self,
        user_id: str,
        target_plan_code: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            q = (
                session.query(BillingPaymentRequestTable)
                .filter(BillingPaymentRequestTable.user_id == user_id)
                .filter(BillingPaymentRequestTable.status.in_([
                    "awaiting_payment",
                    "proof_submitted",
                    "under_review",
                ]))
            )
            if target_plan_code:
                q = q.filter(BillingPaymentRequestTable.target_plan_code == target_plan_code)
            row = q.order_by(BillingPaymentRequestTable.created_at.desc()).first()
            return _row_to_dict(row)

    def list_user_billing_payment_requests(self, user_id: str, limit: int = 30) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(BillingPaymentRequestTable)
                .filter_by(user_id=user_id)
                .order_by(BillingPaymentRequestTable.created_at.desc())
                .limit(max(1, min(int(limit), 200)))
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def submit_billing_payment_proof(
        self,
        request_id: str,
        *,
        transaction_id: Optional[str] = None,
        payer_name: Optional[str] = None,
        payer_email: Optional[str] = None,
        amount: Optional[float] = None,
        currency: Optional[str] = None,
        paid_at: Optional[datetime] = None,
        notes: Optional[str] = None,
        attachment_url: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(BillingPaymentRequestTable).filter_by(request_id=request_id).first()
            if not row:
                return None
            if transaction_id is not None:
                row.proof_transaction_id = str(transaction_id).strip() or None
            row.proof_payer_name = payer_name
            row.proof_payer_email = payer_email
            row.proof_amount = float(amount) if amount is not None else None
            row.proof_currency = str(currency).upper() if currency else None
            row.proof_paid_at = paid_at
            row.proof_notes = notes
            row.proof_attachment_url = attachment_url
            row.proof_submitted_at = _now()
            row.status = "proof_submitted"
            row.updated_at = _now()
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def set_billing_payment_request_status(
        self,
        request_id: str,
        *,
        status: str,
        review_admin_user_id: Optional[str] = None,
        review_decision: Optional[str] = None,
        review_reason: Optional[str] = None,
        reviewed_at: Optional[datetime] = None,
        applied_at: Optional[datetime] = None,
        canceled_at: Optional[datetime] = None,
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(BillingPaymentRequestTable).filter_by(request_id=request_id).first()
            if not row:
                return None
            row.status = status
            if review_admin_user_id is not None:
                row.review_admin_user_id = review_admin_user_id
            if review_decision is not None:
                row.review_decision = review_decision
            if review_reason is not None:
                row.review_reason = review_reason
            if reviewed_at is not None:
                row.reviewed_at = reviewed_at
            if applied_at is not None:
                row.applied_at = applied_at
            if canceled_at is not None:
                row.canceled_at = canceled_at
            row.updated_at = _now()
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def list_billing_payment_requests(
        self,
        *,
        status: Optional[str] = None,
        q: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            query = session.query(BillingPaymentRequestTable)
            if status:
                query = query.filter(BillingPaymentRequestTable.status == status)
            if q:
                like = f"%{q.strip()}%"
                query = query.filter(
                    (BillingPaymentRequestTable.user_id.like(like))
                    | (BillingPaymentRequestTable.request_id.like(like))
                    | (BillingPaymentRequestTable.reference_code.like(like))
                    | (BillingPaymentRequestTable.proof_transaction_id.like(like))
                )
            rows = (
                query.order_by(BillingPaymentRequestTable.created_at.desc())
                .limit(max(1, min(int(limit), 2000)))
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    def record_token_usage(
        self,
        *,
        request_id: str,
        user_id: str,
        model: Optional[str],
        input_tokens: int,
        output_tokens: int,
        total_tokens: int,
        created_at: Optional[datetime] = None,
    ) -> bool:
        if not request_id or not user_id:
            return False
        ts = created_at or _now()
        period_key = ts.strftime("%Y-%m")
        with self._get_session() as session:
            row = TokenUsageRecordTable(
                request_id=request_id,
                user_id=user_id,
                model=model,
                period_key=period_key,
                input_tokens=max(0, int(input_tokens or 0)),
                output_tokens=max(0, int(output_tokens or 0)),
                total_tokens=max(0, int(total_tokens or 0)),
                created_at=ts,
            )
            try:
                session.add(row)
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
                return False

    def get_user_monthly_token_usage(self, user_id: str, period_key: Optional[str] = None) -> int:
        key = period_key or _now().strftime("%Y-%m")
        with self._get_session() as session:
            total = (
                session.query(func.coalesce(func.sum(TokenUsageRecordTable.total_tokens), 0))
                .filter_by(user_id=user_id, period_key=key)
                .scalar()
            )
            return int(total or 0)

    def get_user_billing_quota(self, user_id: str) -> Dict[str, Any]:
        period_key = _now().strftime("%Y-%m")
        sub = self.get_user_subscription(user_id) or {}

        plan_code = str(sub.get("plan_code") or "free")
        sub_status = str(sub.get("status") or "active")
        monthly_limit = int(sub.get("monthly_token_limit") or 10000)

        if plan_code == "enterprise":
            monthly_limit = max(monthly_limit, 0)
        else:
            monthly_limit = max(monthly_limit, 0)

        used = self.get_user_monthly_token_usage(user_id, period_key)
        remaining = max(0, monthly_limit - used) if monthly_limit > 0 else 0
        limit_enforced = bool(_PLAN_LIMIT_ENFORCEMENT.get(plan_code, _DEFAULT_BILLING_LIMIT_ENFORCED))
        blocked = bool(limit_enforced and monthly_limit > 0 and used >= monthly_limit)

        return {
            "user_id": user_id,
            "plan_code": plan_code,
            "subscription_status": sub_status,
            "period_key": period_key,
            "monthly_token_limit": monthly_limit,
            "used_tokens": used,
            "remaining_tokens": remaining,
            "limit_enforced": limit_enforced,
            "blocked": blocked,
        }

    def count_user_generated_machines_all(self, user_id: str) -> int:
        """Count all generated machines (including soft-deleted) for a user."""
        with self._get_session() as session:
            return session.query(GeneratedMachineTable).filter_by(user_id=user_id).count()

    def get_user_labchat_review(self, user_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(LabChatReviewTable).filter_by(user_id=user_id).first()
            return _row_to_dict(row)

    def upsert_user_labchat_review(
        self,
        user_id: str,
        would_pay: bool,
        why: str,
        machine_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._get_session() as session:
            row = session.query(LabChatReviewTable).filter_by(user_id=user_id).first()
            now = _now()
            if row is None:
                row = LabChatReviewTable(
                    user_id=user_id,
                    would_pay=bool(would_pay),
                    why=str(why),
                    machine_id=machine_id,
                    created_at=now,
                    updated_at=now,
                )
                session.add(row)
            else:
                row.would_pay = bool(would_pay)
                row.why = str(why)
                row.machine_id = machine_id or row.machine_id
                row.updated_at = now
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    # ----------------------------------------------------------
    # VPN PEER OPERATIONS
    # ----------------------------------------------------------

    def create_vpn_peer(self, data: Dict[str, Any]) -> Dict[str, Any]:
        with self._get_session() as session:
            row = VPNPeerTable(
                user_id     = data['user_id'],
                machine_id  = data['machine_id'],
                public_key  = data['public_key'],
                private_key = data['private_key'],
                assigned_ip = data['assigned_ip'],
                config_text = data.get('config_text'),
                created_at  = _now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_vpn_peer(self, user_id: str, machine_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(VPNPeerTable).filter_by(
                user_id=user_id, machine_id=machine_id,
            ).filter(VPNPeerTable.revoked_at.is_(None)).first()
            return _row_to_dict(row)

    def list_active_vpn_peers(self) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = session.query(VPNPeerTable).filter(
                VPNPeerTable.revoked_at.is_(None)
            ).all()
            return [_row_to_dict(r) for r in rows]

    def revoke_vpn_peer(self, user_id: str, machine_id: str) -> bool:
        with self._get_session() as session:
            row = session.query(VPNPeerTable).filter_by(
                user_id=user_id, machine_id=machine_id,
            ).filter(VPNPeerTable.revoked_at.is_(None)).first()
            if not row:
                return False
            row.revoked_at = _now()
            session.commit()
            return True

    # ----------------------------------------------------------
    # ORGANIZATION OPERATIONS (Enterprise)
    # ----------------------------------------------------------

    def create_organization(self, org_data: Dict[str, Any]) -> Dict[str, Any]:
        with self._get_session() as session:
            row = OrganizationTable(
                organization_id = org_data['organization_id'],
                name            = org_data['name'],
                created_at      = _now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_organization(
        self, organization_id: str
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(OrganizationTable).filter_by(
                organization_id=organization_id
            ).first()
            return _row_to_dict(row)

    def create_enterprise_user(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        now = _now()
        user_data['created_at'] = now
        user_data['updated_at'] = now

        with self._get_session() as session:
            row = UserTable(
                user_id             = user_data['user_id'],
                username            = user_data['username'],
                email               = user_data['email'],
                password            = user_data.get('password', ''),
                full_name           = user_data.get('full_name', ''),
                role                = user_data.get('role', 'enterprise_staff'),
                organization_id     = user_data.get('organization_id'),
                total_points        = 0,
                machines_solved     = 0,
                campaigns_completed = 0,
                current_streak      = 0,
                longest_streak      = 0,
                preferences         = {},
                created_at          = now,
                updated_at          = now,
                last_activity_at    = now,
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_staff_by_organization(
        self, organization_id: str
    ) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(UserTable)
                .filter_by(organization_id=organization_id, role='enterprise_staff')
                .order_by(UserTable.created_at.desc())
                .all()
            )
            results = []
            for row in rows:
                d = _row_to_dict(row)
                d.pop('password', None)
                results.append(d)
            return results

    # ----------------------------------------------------------
    # TEACHER-STUDENT OPERATIONS
    # ----------------------------------------------------------

    def create_teacher_student_link(
        self, teacher_id: str, student_id: str
    ) -> bool:
        """Link a student to a teacher. Returns False on duplicate."""
        with self._get_session() as session:
            try:
                row = TeacherStudentTable(
                    teacher_id=teacher_id,
                    student_id=student_id,
                    created_at=_now(),
                )
                session.add(row)
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
                return False

    def create_teacher_student_links_batch(
        self, teacher_id: str, student_ids: List[str]
    ) -> int:
        """Bulk-link students to a teacher. Returns count of new links."""
        count = 0
        with self._get_session() as session:
            for sid in student_ids:
                try:
                    row = TeacherStudentTable(
                        teacher_id=teacher_id,
                        student_id=sid,
                        created_at=_now(),
                    )
                    session.add(row)
                    session.flush()
                    count += 1
                except IntegrityError:
                    session.rollback()
                    session = self._get_session()
            session.commit()
        return count

    def get_teacher_students(
        self, teacher_id: str
    ) -> List[Dict[str, Any]]:
        """Return all students linked to a teacher, with user info."""
        with self._get_session() as session:
            rows = (
                session.query(UserTable)
                .join(
                    TeacherStudentTable,
                    UserTable.user_id == TeacherStudentTable.student_id,
                )
                .filter(TeacherStudentTable.teacher_id == teacher_id)
                .order_by(UserTable.created_at.desc())
                .all()
            )
            results = []
            for row in rows:
                d = _row_to_dict(row)
                d.pop('password', None)
                results.append(d)
            return results

    def get_teacher_student_count(self, teacher_id: str) -> int:
        with self._get_session() as session:
            return (
                session.query(TeacherStudentTable)
                .filter_by(teacher_id=teacher_id)
                .count()
            )

    # ----------------------------------------------------------
    # TEACHER SETTINGS OPERATIONS
    # ----------------------------------------------------------

    def get_teacher_settings(
        self, teacher_id: str
    ) -> Dict[str, Any]:
        """Get or create teacher settings with defaults."""
        with self._get_session() as session:
            row = session.query(TeacherSettingsTable).filter_by(
                teacher_id=teacher_id
            ).first()
            if row:
                return _row_to_dict(row)
            # Auto-create defaults
            row = TeacherSettingsTable(
                teacher_id=teacher_id,
                max_students=30,
                csv_uploaded=False,
                updated_at=_now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def update_teacher_settings(
        self,
        teacher_id: str,
        settings: Dict[str, Any],
        admin_id: Optional[str] = None,
    ) -> bool:
        with self._get_session() as session:
            row = session.query(TeacherSettingsTable).filter_by(
                teacher_id=teacher_id
            ).first()
            if not row:
                row = TeacherSettingsTable(
                    teacher_id=teacher_id,
                    updated_at=_now(),
                )
                session.add(row)
            if 'max_students' in settings:
                row.max_students = settings['max_students']
            if 'csv_uploaded' in settings:
                row.csv_uploaded = settings['csv_uploaded']
            if admin_id:
                row.updated_by = admin_id
            row.updated_at = _now()
            session.commit()
            return True

    # ----------------------------------------------------------
    # CAMPAIGN ASSIGNMENT OPERATIONS
    # ----------------------------------------------------------

    def create_campaign_assignment(
        self,
        campaign_id: str,
        user_id: str,
        assigned_by: str,
    ) -> Optional[Dict[str, Any]]:
        """Assign a campaign to a user. Returns None on duplicate."""
        with self._get_session() as session:
            try:
                row = CampaignAssignmentTable(
                    campaign_id=campaign_id,
                    user_id=user_id,
                    assigned_by=assigned_by,
                    assigned_at=_now(),
                    status='pending',
                )
                session.add(row)
                session.commit()
                session.refresh(row)
                return _row_to_dict(row)
            except IntegrityError:
                session.rollback()
                return None

    def create_campaign_assignments_batch(
        self,
        campaign_id: str,
        user_ids: List[str],
        assigned_by: str,
    ) -> List[Dict[str, Any]]:
        """Bulk-assign a campaign to multiple users."""
        results = []
        with self._get_session() as session:
            for uid in user_ids:
                try:
                    row = CampaignAssignmentTable(
                        campaign_id=campaign_id,
                        user_id=uid,
                        assigned_by=assigned_by,
                        assigned_at=_now(),
                        status='pending',
                    )
                    session.add(row)
                    session.flush()
                    results.append(_row_to_dict(row))
                except IntegrityError:
                    session.rollback()
                    session = self._get_session()
            session.commit()
        return results

    def get_campaign_assignments(
        self, campaign_id: str
    ) -> List[Dict[str, Any]]:
        """All assignments for a campaign, with user info."""
        with self._get_session() as session:
            rows = (
                session.query(
                    CampaignAssignmentTable,
                    UserTable.username,
                    UserTable.email,
                    UserTable.full_name,
                )
                .join(
                    UserTable,
                    CampaignAssignmentTable.user_id == UserTable.user_id,
                )
                .filter(CampaignAssignmentTable.campaign_id == campaign_id)
                .order_by(CampaignAssignmentTable.assigned_at.desc())
                .all()
            )
            results = []
            for assignment, username, email, full_name in rows:
                d = _row_to_dict(assignment)
                d['username']  = username
                d['email']     = email
                d['full_name'] = full_name
                results.append(d)
            return results

    def get_user_assigned_campaigns(
        self, user_id: str
    ) -> List[Dict[str, Any]]:
        """All campaigns assigned to a specific user, with campaign info."""
        with self._get_session() as session:
            rows = (
                session.query(CampaignAssignmentTable, CampaignTable)
                .join(
                    CampaignTable,
                    CampaignAssignmentTable.campaign_id == CampaignTable.campaign_id,
                )
                .filter(
                    CampaignAssignmentTable.user_id == user_id,
                    CampaignTable.deleted_at.is_(None),
                )
                .order_by(CampaignAssignmentTable.assigned_at.desc())
                .all()
            )
            results = []
            for assignment, campaign in rows:
                d = _row_to_dict(assignment)
                d['campaign'] = _row_to_dict(campaign)
                results.append(d)
            return results

    def get_campaign_share_count(self, campaign_id: str) -> int:
        """Count how many users a campaign has been shared/assigned to."""
        with self._get_session() as session:
            return (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id)
                .count()
            )

    def start_campaign_assignment(
        self,
        campaign_id: str,
        user_id: str,
        time_limit_minutes: int = 30,
    ) -> Optional[Dict[str, Any]]:
        """Student starts a campaign — sets timer."""
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            if not row:
                return None
            if row.status != 'pending':
                return _row_to_dict(row)  # already started
            now = _now()
            row.started_at = now
            row.expires_at = now + timedelta(minutes=time_limit_minutes)
            row.status     = 'active'
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def complete_campaign_assignment(
        self, campaign_id: str, user_id: str
    ) -> bool:
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            if not row:
                return False
            row.status = 'completed'
            session.commit()
            return True

    def expire_campaign_assignment(
        self, campaign_id: str, user_id: str
    ) -> bool:
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            if not row:
                return False
            row.status = 'expired'
            session.commit()
            return True

    def extend_campaign_assignment(
        self,
        campaign_id: str,
        user_id: str,
        minutes: int = 60,
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            if not row:
                return None
            if row.status not in ('active', 'pending'):
                return _row_to_dict(row)

            now = _now()
            base = row.expires_at or now
            if base < now:
                base = now
            row.expires_at = base + timedelta(minutes=max(1, int(minutes)))
            if row.started_at is None:
                row.started_at = now
            if row.status == 'pending':
                row.status = 'active'
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def extend_active_campaign_assignments(
        self,
        campaign_id: str,
        minutes: int = 60,
    ) -> int:
        with self._get_session() as session:
            rows = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, status='active')
                .all()
            )
            if not rows:
                return 0
            now = _now()
            delta = timedelta(minutes=max(1, int(minutes)))
            changed = 0
            for row in rows:
                base = row.expires_at or now
                if base < now:
                    base = now
                row.expires_at = base + delta
                changed += 1
            session.commit()
            return changed

    def get_active_assignments_past_expiry(self) -> List[Dict[str, Any]]:
        """Return active assignments where expires_at < NOW()."""
        session = self._get_session()
        try:
            now = _now()
            rows = (
                session.query(CampaignAssignmentTable)
                .filter(
                    CampaignAssignmentTable.status == 'active',
                    CampaignAssignmentTable.expires_at != None,
                    CampaignAssignmentTable.expires_at < now,
                )
                .all()
            )
            return [_row_to_dict(r) for r in rows]
        finally:
            session.close()

    def get_campaign_assignment(
        self, campaign_id: str, user_id: str
    ) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = (
                session.query(CampaignAssignmentTable)
                .filter_by(campaign_id=campaign_id, user_id=user_id)
                .first()
            )
            return _row_to_dict(row)

    # ----------------------------------------------------------
    # CAMPAIGN GRADING OPERATIONS
    # ----------------------------------------------------------

    def upsert_campaign_grade(
        self,
        campaign_id: str,
        student_id: str,
        graded_by: str,
        grade: Optional[str] = None,
        score: Optional[int] = None,
        feedback: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Create or update a grade for a student in a campaign."""
        with self._get_session() as session:
            row = (
                session.query(CampaignGradeTable)
                .filter_by(campaign_id=campaign_id, student_id=student_id)
                .first()
            )
            if row:
                if grade is not None:
                    row.grade = grade
                if score is not None:
                    row.score = score
                if feedback is not None:
                    row.feedback = feedback
                row.graded_by = graded_by
                row.graded_at = _now()
            else:
                row = CampaignGradeTable(
                    campaign_id=campaign_id,
                    student_id=student_id,
                    graded_by=graded_by,
                    grade=grade,
                    score=score,
                    feedback=feedback,
                    graded_at=_now(),
                )
                session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_campaign_grades(
        self, campaign_id: str
    ) -> List[Dict[str, Any]]:
        """All grades for a campaign, with student info."""
        with self._get_session() as session:
            rows = (
                session.query(
                    CampaignGradeTable,
                    UserTable.username,
                    UserTable.email,
                    UserTable.full_name,
                )
                .join(
                    UserTable,
                    CampaignGradeTable.student_id == UserTable.user_id,
                )
                .filter(CampaignGradeTable.campaign_id == campaign_id)
                .order_by(CampaignGradeTable.graded_at.desc())
                .all()
            )
            results = []
            for grade_row, username, email, full_name in rows:
                d = _row_to_dict(grade_row)
                d['username']  = username
                d['email']     = email
                d['full_name'] = full_name
                results.append(d)
            return results

    def get_campaign_progress_for_all_students(
        self, campaign_id: str
    ) -> List[Dict[str, Any]]:
        """
        Teacher view: progress of every assigned student in a campaign.
        Returns one entry per student with aggregated progress.
        """
        with self._get_session() as session:
            # Get all assignments
            assignments = (
                session.query(
                    CampaignAssignmentTable,
                    UserTable.username,
                    UserTable.email,
                    UserTable.full_name,
                )
                .join(
                    UserTable,
                    CampaignAssignmentTable.user_id == UserTable.user_id,
                )
                .filter(CampaignAssignmentTable.campaign_id == campaign_id)
                .all()
            )

            # Get campaign machine count
            campaign = (
                session.query(CampaignTable)
                .filter_by(campaign_id=campaign_id)
                .first()
            )
            total_machines = campaign.machine_count if campaign else 0

            results = []
            for assignment, username, email, full_name in assignments:
                # Per-student progress
                progress_rows = (
                    session.query(ProgressTable)
                    .filter_by(
                        user_id=assignment.user_id,
                        campaign_id=campaign_id,
                    )
                    .all()
                )
                solved = sum(1 for p in progress_rows if p.solved)
                points = sum(p.points_earned for p in progress_rows)
                attempts = sum(p.attempts for p in progress_rows)

                # Grade if exists
                grade_row = (
                    session.query(CampaignGradeTable)
                    .filter_by(
                        campaign_id=campaign_id,
                        student_id=assignment.user_id,
                    )
                    .first()
                )

                results.append({
                    'user_id':        assignment.user_id,
                    'username':       username,
                    'email':          email,
                    'full_name':      full_name,
                    'status':         assignment.status,
                    'started_at':     assignment.started_at,
                    'expires_at':     assignment.expires_at,
                    'machines_solved': solved,
                    'total_machines': total_machines,
                    'total_points':  points,
                    'total_attempts': attempts,
                    'completion_pct': round(solved / total_machines * 100) if total_machines else 0,
                    'grade':         grade_row.grade if grade_row else None,
                    'score':         grade_row.score if grade_row else None,
                    'feedback':      grade_row.feedback if grade_row else None,
                })
            return results

    def get_org_campaigns(
        self, organization_id: str
    ) -> List[Dict[str, Any]]:
        """All campaigns in an organization (for admin monitoring)."""
        with self._get_session() as session:
            rows = (
                session.query(CampaignTable, UserTable.username)
                .join(UserTable, CampaignTable.user_id == UserTable.user_id)
                .filter(
                    CampaignTable.organization_id == organization_id,
                    CampaignTable.deleted_at.is_(None),
                )
                .order_by(CampaignTable.created_at.desc())
                .all()
            )
            results = []
            for campaign, creator_name in rows:
                d = _row_to_dict(campaign)
                d['creator_username'] = creator_name
                # Count assignments
                d['assignment_count'] = (
                    session.query(CampaignAssignmentTable)
                    .filter_by(campaign_id=campaign.campaign_id)
                    .count()
                )
                results.append(d)
            return results

    # ----------------------------------------------------------
    # CO-OP / RACE SESSION OPERATIONS
    # ----------------------------------------------------------

    def create_coop_session(
        self,
        session_id: str,
        machine_id: str,
        mode: str,
        owner_id: str,
        partner_id: str,
    ) -> Dict[str, Any]:
        with self._get_session() as session:
            row = CoopSessionTable(
                session_id=session_id,
                machine_id=machine_id,
                mode=mode,
                owner_id=owner_id,
                partner_id=partner_id,
                status='pending',
                created_at=_now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_coop_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(CoopSessionTable).filter_by(session_id=session_id).first()
            return _row_to_dict(row)

    def get_coop_sessions_for_user(self, user_id: str) -> List[Dict[str, Any]]:
        """Return active and pending coop sessions where the user is owner or partner."""
        with self._get_session() as session:
            rows = session.query(CoopSessionTable).filter(
                ((CoopSessionTable.owner_id == user_id) | (CoopSessionTable.partner_id == user_id)),
                CoopSessionTable.status.in_(['pending', 'active']),
            ).order_by(CoopSessionTable.created_at.desc()).all()
            return [_row_to_dict(r) for r in rows]

    def update_coop_session(self, session_id: str, **kwargs) -> bool:
        """Generic update — pass column names as keyword arguments."""
        with self._get_session() as session:
            row = session.query(CoopSessionTable).filter_by(session_id=session_id).first()
            if not row:
                return False
            for key, value in kwargs.items():
                if hasattr(row, key):
                    setattr(row, key, value)
            session.commit()
            return True

    def add_chat_message(
        self, session_id: str, user_id: str, username: str, message: str
    ) -> Dict[str, Any]:
        with self._get_session() as session:
            row = CoopChatTable(
                session_id=session_id,
                user_id=user_id,
                username=username,
                message=message,
                created_at=_now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return _row_to_dict(row)

    def get_chat_messages(self, session_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = (
                session.query(CoopChatTable)
                .filter_by(session_id=session_id)
                .order_by(CoopChatTable.created_at.asc())
                .limit(limit)
                .all()
            )
            return [_row_to_dict(r) for r in rows]

    # ----------------------------------------------------------
    # RAW COLLECTION-STYLE ACCESS (proxy bridge)
    # ----------------------------------------------------------

    @property
    def campaigns(self):
        return _CampaignProxy(self)

    @property
    def progress(self):
        return _ProgressProxy(self)

    @property
    def submissions(self):
        return _SubmissionProxy(self)

    @property
    def users(self):
        return _UserProxy(self)

    # ----------------------------------------------------------
    # Social: profile privacy
    # ----------------------------------------------------------

    def set_profile_privacy(self, user_id: str, is_private: bool) -> bool:
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(user_id=user_id).first()
            if not row:
                return False
            prefs = dict(row.preferences or {})
            prefs['is_private'] = is_private
            row.preferences = prefs
            session.commit()
            return True

    def is_profile_private(self, user_id: str) -> bool:
        with self._get_session() as session:
            row = session.query(UserTable).filter_by(user_id=user_id).first()
            if not row:
                return False
            return bool((row.preferences or {}).get('is_private', False))

    # ----------------------------------------------------------
    # Social: friendships
    # ----------------------------------------------------------

    def send_friend_request(self, requester_id: str, addressee_id: str) -> Dict[str, Any]:
        with self._get_session() as session:
            reverse = session.query(FriendshipTable).filter_by(
                requester_id=addressee_id, addressee_id=requester_id).first()
            if reverse and reverse.status == 'pending':
                reverse.status = 'accepted'
                reverse.updated_at = _now()
                session.commit()
                return {'status': 'accepted', 'auto_accepted': True, 'id': reverse.id}
            existing = session.query(FriendshipTable).filter_by(
                requester_id=requester_id, addressee_id=addressee_id).first()
            if existing:
                return {'status': existing.status, 'already_exists': True, 'id': existing.id}
            row = FriendshipTable(
                requester_id=requester_id,
                addressee_id=addressee_id,
                status='pending',
                created_at=_now(),
                updated_at=_now(),
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            return {'status': 'pending', 'id': row.id}

    def respond_friend_request(self, friendship_id: int, addressee_id: str, action: str) -> bool:
        with self._get_session() as session:
            row = session.query(FriendshipTable).filter_by(
                id=friendship_id, addressee_id=addressee_id, status='pending').first()
            if not row:
                return False
            row.status = action
            row.updated_at = _now()
            session.commit()
            return True

    def get_friendship_status(self, user_a: str, user_b: str) -> Optional[str]:
        with self._get_session() as session:
            row = session.query(FriendshipTable).filter(
                ((FriendshipTable.requester_id == user_a) & (FriendshipTable.addressee_id == user_b)) |
                ((FriendshipTable.requester_id == user_b) & (FriendshipTable.addressee_id == user_a))
            ).first()
            if not row:
                return None
            if row.status == 'accepted':
                return 'friends'
            if row.requester_id == user_a:
                return 'request_sent'
            return 'request_received'

    def get_friendship_row(self, user_a: str, user_b: str) -> Optional[Dict[str, Any]]:
        with self._get_session() as session:
            row = session.query(FriendshipTable).filter(
                ((FriendshipTable.requester_id == user_a) & (FriendshipTable.addressee_id == user_b)) |
                ((FriendshipTable.requester_id == user_b) & (FriendshipTable.addressee_id == user_a))
            ).first()
            if not row:
                return None
            return {'id': row.id, 'status': row.status,
                    'requester_id': row.requester_id, 'addressee_id': row.addressee_id}

    def get_friends(self, user_id: str) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = session.query(FriendshipTable).filter(
                ((FriendshipTable.requester_id == user_id) | (FriendshipTable.addressee_id == user_id)),
                FriendshipTable.status == 'accepted'
            ).all()
            friends = []
            for r in rows:
                fid = r.addressee_id if r.requester_id == user_id else r.requester_id
                u = session.query(UserTable).filter_by(user_id=fid).first()
                if u:
                    friends.append({'user_id': fid, 'username': u.username,
                                    'full_name': u.full_name, 'since': r.updated_at.isoformat()})
            return friends

    def get_pending_requests(self, user_id: str) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = session.query(FriendshipTable).filter_by(
                addressee_id=user_id, status='pending').order_by(
                FriendshipTable.created_at.desc()).all()
            result = []
            for r in rows:
                u = session.query(UserTable).filter_by(user_id=r.requester_id).first()
                result.append({
                    'friendship_id': r.id,
                    'user_id': r.requester_id,
                    'username': u.username if u else r.requester_id,
                    'full_name': u.full_name if u else '',
                    'sent_at': r.created_at.isoformat(),
                })
            return result

    def remove_friend(self, user_a: str, user_b: str) -> bool:
        with self._get_session() as session:
            deleted = session.query(FriendshipTable).filter(
                ((FriendshipTable.requester_id == user_a) & (FriendshipTable.addressee_id == user_b)) |
                ((FriendshipTable.requester_id == user_b) & (FriendshipTable.addressee_id == user_a))
            ).delete(synchronize_session=False)
            session.commit()
            return deleted > 0

    # ----------------------------------------------------------
    # Social: notifications
    # ----------------------------------------------------------

    def create_notification(self, user_id: str, actor_id: str,
                             notif_type: str, message: str, ref_id: str = None) -> str:
        import uuid as _uuid
        notif_id = str(_uuid.uuid4())
        with self._get_session() as session:
            row = NotificationTable(
                notif_id=notif_id, user_id=user_id, actor_id=actor_id,
                notif_type=notif_type, message=message, ref_id=ref_id,
                read=False, created_at=_now(),
            )
            session.add(row)
            session.commit()
        return notif_id

    def get_notifications(self, user_id: str, limit: int = 30) -> List[Dict[str, Any]]:
        with self._get_session() as session:
            rows = session.query(NotificationTable).filter_by(user_id=user_id)\
                .order_by(NotificationTable.created_at.desc()).limit(limit).all()
            result = []
            for r in rows:
                actor_username = None
                if r.actor_id:
                    u = session.query(UserTable).filter_by(user_id=r.actor_id).first()
                    actor_username = u.username if u else None
                result.append({
                    'notif_id': r.notif_id, 'notif_type': r.notif_type,
                    'message': r.message, 'read': r.read, 'ref_id': r.ref_id,
                    'actor_id': r.actor_id, 'actor_username': actor_username,
                    'created_at': r.created_at.isoformat(),
                })
            return result

    def count_unread_notifications(self, user_id: str) -> int:
        with self._get_session() as session:
            return session.query(NotificationTable).filter_by(
                user_id=user_id, read=False).count()

    def mark_notifications_read(self, user_id: str, notif_ids: List[str] = None) -> int:
        with self._get_session() as session:
            q = session.query(NotificationTable).filter_by(user_id=user_id, read=False)
            if notif_ids:
                q = q.filter(NotificationTable.notif_id.in_(notif_ids))
            count = q.update({'read': True}, synchronize_session=False)
            session.commit()
            return count


# ============================================================
# Proxy Classes  [FIX-S1] [FIX-S2]
# ============================================================

class _UserProxy:
    def __init__(self, manager: DatabaseManager):
        self._m = manager

    def find_one(self, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        session = SessionLocal()
        try:
            q = session.query(UserTable)
            for key, value in query.items():
                if key not in _USER_READABLE_COLS:          # [FIX-S1]
                    continue
                q = q.filter(getattr(UserTable, key) == value)
            row = q.first()
            result = _row_to_dict(row)
            if result:
                result.pop('password', None)               # never expose hash
            return result
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()

    def update_one(self, query: Dict, update: Dict) -> Any:
        session = SessionLocal()
        try:
            q = session.query(UserTable)
            for key, value in query.items():
                if key not in _USER_READABLE_COLS:         # [FIX-S1]
                    continue
                q = q.filter(getattr(UserTable, key) == value)
            row = q.first()
            if not row:
                return _FakeResult(0)
            if '$inc' in update:
                for field, val in update['$inc'].items():
                    if field in _USER_WRITABLE_COLS:       # [FIX-S1]
                        setattr(row, field, getattr(row, field) + val)
            if '$set' in update:
                for field, val in update['$set'].items():
                    if field in _USER_WRITABLE_COLS:       # [FIX-S1]
                        setattr(row, field, val)
            session.commit()
            return _FakeResult(1)
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()


class _CampaignProxy:
    def __init__(self, manager: DatabaseManager):
        self._m = manager

    def find_one(self, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        session = SessionLocal()
        try:
            q = session.query(CampaignTable).filter(
                CampaignTable.deleted_at.is_(None)
            )
            for key, value in query.items():
                if key not in _CAMPAIGN_READABLE_COLS:     # [FIX-S1]
                    continue
                q = q.filter(getattr(CampaignTable, key) == value)
            row = q.first()
            campaign = _row_to_dict(row)
            if campaign:
                campaign['machines'] = self._m._fetch_machines(
                    session, campaign['campaign_id']
                )
            return campaign
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()

    def find(self, query: Dict[str, Any] = None) -> List[Dict[str, Any]]:
        session = SessionLocal()
        try:
            q = session.query(CampaignTable).filter(
                CampaignTable.deleted_at.is_(None)
            )
            if query:
                for key, value in query.items():
                    if key not in _CAMPAIGN_READABLE_COLS: # [FIX-S1]
                        continue
                    q = q.filter(getattr(CampaignTable, key) == value)
            rows = q.all()
            campaign_ids = [r.campaign_id for r in rows]
            machines_map = self._m._fetch_machines_batch(session, campaign_ids)
            campaigns = []
            for r in rows:
                d = _row_to_dict(r)
                if d:
                    d['machines'] = machines_map.get(r.campaign_id, [])
                    campaigns.append(d)
            return campaigns
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()

    def delete_one(self, query: Dict[str, Any]) -> Any:
        session = SessionLocal()
        try:
            q = session.query(CampaignTable).filter(
                CampaignTable.deleted_at.is_(None)
            )
            for key, value in query.items():
                if key not in _CAMPAIGN_READABLE_COLS:     # [FIX-S1]
                    continue
                q = q.filter(getattr(CampaignTable, key) == value)
            row = q.first()
            if row:
                row.deleted_at = _now()                   # soft delete [FIX-R1]
                session.commit()
                return _FakeResult(1)
            return _FakeResult(0)
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()

    def update_one(self, query: Dict, update: Dict) -> Any:
        session = SessionLocal()
        try:
            q = session.query(CampaignTable).filter(
                CampaignTable.deleted_at.is_(None)
            )
            for key, value in query.items():
                if key not in _CAMPAIGN_READABLE_COLS:     # [FIX-S1]
                    continue
                q = q.filter(getattr(CampaignTable, key) == value)
            row = q.first()
            if not row:
                return _FakeResult(0)
            if '$set' in update:
                for field, val in update['$set'].items():
                    if field in _CAMPAIGN_WRITABLE_COLS:   # [FIX-S1]
                        setattr(row, field, val)
            if '$inc' in update:
                for field, val in update['$inc'].items():
                    if field in _CAMPAIGN_WRITABLE_COLS:   # [FIX-S1]
                        setattr(row, field, getattr(row, field) + val)
            session.commit()
            return _FakeResult(1)
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()


class _ProgressProxy:
    def __init__(self, manager: DatabaseManager):
        self._m = manager

    def find_one(self, query: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        session = SessionLocal()
        try:
            q = session.query(ProgressTable)
            for key, value in query.items():
                if key not in _PROGRESS_READABLE_COLS:     # [FIX-S1]
                    continue
                q = q.filter(getattr(ProgressTable, key) == value)
            return _row_to_dict(q.first())
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()

    def delete_many(self, query: Dict[str, Any]) -> Any:
        session = SessionLocal()
        try:
            q = session.query(ProgressTable)
            for key, value in query.items():
                if key not in _PROGRESS_READABLE_COLS:     # [FIX-S1]
                    continue
                q = q.filter(getattr(ProgressTable, key) == value)
            count = q.delete(synchronize_session=False)
            session.commit()
            return _FakeResult(count)
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()

    def count_documents(self, query: Dict[str, Any]) -> int:
        session = SessionLocal()
        try:
            q = session.query(ProgressTable)
            for key, value in query.items():
                if key not in _PROGRESS_READABLE_COLS:     # [FIX-S1]
                    continue
                q = q.filter(getattr(ProgressTable, key) == value)
            return q.count()
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()


class _SubmissionProxy:
    def __init__(self, manager: DatabaseManager):
        self._m = manager

    def delete_many(self, query: Dict[str, Any]) -> Any:
        session = SessionLocal()
        try:
            q = session.query(SubmissionTable)
            if query:
                for key, value in query.items():
                    if key not in _SUBMISSION_READABLE_COLS:  # [FIX-S1]
                        continue
                    q = q.filter(getattr(SubmissionTable, key) == value)
            count = q.delete(synchronize_session=False)
            session.commit()
            return _FakeResult(count)
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()

    def count_documents(self, query: Dict[str, Any] = None) -> int:
        session = SessionLocal()
        try:
            q = session.query(SubmissionTable)
            if query:
                for key, value in query.items():
                    if key not in _SUBMISSION_READABLE_COLS:  # [FIX-S1]
                        continue
                    q = q.filter(getattr(SubmissionTable, key) == value)
            return q.count()
        except Exception:
            session.rollback()                             # [FIX-S2]
            raise
        finally:
            session.close()


class _FakeResult:
    def __init__(self, modified_count: int):
        self.modified_count = modified_count
        self.deleted_count  = modified_count


# ============================================================
# Singleton — thread-safe via double-checked locking
# ============================================================

_db_manager: Optional[DatabaseManager] = None
_db_lock = threading.Lock()


def get_db() -> DatabaseManager:
    global _db_manager
    if _db_manager is None:
        with _db_lock:
            if _db_manager is None:
                _db_manager = DatabaseManager()
    return _db_manager
