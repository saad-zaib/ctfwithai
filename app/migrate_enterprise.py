"""
One-time migration script to add enterprise columns to existing MySQL tables.
Run this once after updating database.py with the new OrganizationTable and enterprise fields.

Usage:
    python migrate_enterprise.py
"""
import sys
import os

# Add the project root to path so imports work
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dotenv import load_dotenv
from pathlib import Path

load_dotenv(Path(__file__).resolve().parent / '.env')

from sqlalchemy import create_engine, text, inspect
from sqlalchemy.exc import NoSuchTableError

DATABASE_URL = os.getenv(
    'DATABASE_URL',
    'mysql+pymysql://root:yourpassword@localhost:3306/ctfwithai'
)

engine = create_engine(DATABASE_URL, echo=False)


def _fk_exists(conn, table_name: str, constraint_name: str) -> bool:
    row = conn.execute(
        text("""
            SELECT COUNT(*) AS cnt
            FROM information_schema.TABLE_CONSTRAINTS
            WHERE TABLE_SCHEMA = DATABASE()
              AND TABLE_NAME = :table_name
              AND CONSTRAINT_NAME = :constraint_name
              AND CONSTRAINT_TYPE = 'FOREIGN KEY'
        """),
        {"table_name": table_name, "constraint_name": constraint_name},
    ).first()
    return bool(row and row[0] > 0)


def _index_exists(conn, table_name: str, index_name: str) -> bool:
    row = conn.execute(
        text("""
            SELECT COUNT(*) AS cnt
            FROM information_schema.STATISTICS
            WHERE TABLE_SCHEMA = DATABASE()
              AND TABLE_NAME = :table_name
              AND INDEX_NAME = :index_name
        """),
        {"table_name": table_name, "index_name": index_name},
    ).first()
    return bool(row and row[0] > 0)


def _org_fk_present(conn) -> bool:
    row = conn.execute(
        text("""
            SELECT COUNT(*) AS cnt
            FROM information_schema.KEY_COLUMN_USAGE
            WHERE TABLE_SCHEMA = DATABASE()
              AND TABLE_NAME = 'users'
              AND COLUMN_NAME = 'organization_id'
              AND REFERENCED_TABLE_NAME = 'organizations'
              AND REFERENCED_COLUMN_NAME = 'organization_id'
        """)
    ).first()
    return bool(row and row[0] > 0)


def migrate():
    with engine.connect() as conn:
        inspector = inspect(engine)

        # ── 1. Create organizations table if it doesn't exist ────────────────
        existing_tables = inspector.get_table_names()
        if 'organizations' not in existing_tables:
            conn.execute(text("""
                CREATE TABLE organizations (
                    id              INT AUTO_INCREMENT PRIMARY KEY,
                    organization_id VARCHAR(64) NOT NULL UNIQUE,
                    name            VARCHAR(256) NOT NULL,
                    created_at      DATETIME DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_org_id (organization_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """))
            print("[OK] Created 'organizations' table")
        else:
            print("[SKIP] 'organizations' table already exists")

        # Ensure organizations.organization_id has a stable definition for FK compatibility.
        conn.execute(text("""
            ALTER TABLE organizations
            MODIFY COLUMN organization_id VARCHAR(64)
            CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL
        """))

        # Fresh database bootstrap: create users table directly if missing.
        if 'users' not in existing_tables:
            print("[INFO] 'users' table not found; creating baseline 'users' table...")
            conn.execute(text("""
                CREATE TABLE users (
                    id               INT AUTO_INCREMENT PRIMARY KEY,
                    user_id          VARCHAR(64) NOT NULL UNIQUE,
                    username         VARCHAR(128) NOT NULL UNIQUE,
                    email            VARCHAR(256) NOT NULL UNIQUE,
                    phone            VARCHAR(32) NULL,
                    password         VARCHAR(256) NOT NULL,
                    full_name        VARCHAR(256) NULL,
                    role             VARCHAR(32) NOT NULL DEFAULT 'individual',
                    organization_id  VARCHAR(64)
                        CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NULL,
                    total_points        INT DEFAULT 0,
                    machines_solved     INT DEFAULT 0,
                    campaigns_completed INT DEFAULT 0,
                    current_streak      INT DEFAULT 0,
                    longest_streak      INT DEFAULT 0,
                    preferences         JSON,
                    created_at          DATETIME DEFAULT CURRENT_TIMESTAMP,
                    updated_at          DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    last_activity_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_users_org_id (organization_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            """))
            print("[OK] Created baseline 'users' table")
            inspector = inspect(engine)
            existing_tables = inspector.get_table_names()

        if 'users' not in existing_tables:
            raise RuntimeError(
                "Required table 'users' still does not exist after bootstrap. "
                "Check DATABASE_URL/.env and database model imports."
            )

        # ── 2. Add account_type column to users table ────────────────────────
        try:
            user_columns = [col['name'] for col in inspector.get_columns('users')]
        except NoSuchTableError as exc:
            raise RuntimeError(
                "Migration requires 'users' table, but it was not found."
            ) from exc

        # Normalize users.organization_id definition for FK compatibility on legacy DBs.
        if 'organization_id' in user_columns:
            conn.execute(text("""
                ALTER TABLE users
                MODIFY COLUMN organization_id VARCHAR(64)
                CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NULL
            """))

        if 'account_type' not in user_columns:
            conn.execute(text("""
                ALTER TABLE users
                ADD COLUMN account_type VARCHAR(32) NOT NULL DEFAULT 'individual'
                AFTER `role`
            """))
            print("[OK] Added 'account_type' column to users")
        else:
            print("[SKIP] 'account_type' column already exists in users")

        # ── 3. Add organization_id column to users table ─────────────────────
        if 'organization_id' not in user_columns:
            conn.execute(text("""
                ALTER TABLE users
                ADD COLUMN organization_id VARCHAR(64) NULL DEFAULT NULL
                AFTER account_type
            """))
            print("[OK] Added 'organization_id' column to users")
        else:
            print("[SKIP] 'organization_id' column already exists in users")

        # Ensure index exists for organization_id.
        if not _index_exists(conn, "users", "idx_users_org_id"):
            conn.execute(text("CREATE INDEX idx_users_org_id ON users (organization_id)"))
            print("[OK] Added 'idx_users_org_id' index")
        else:
            print("[SKIP] 'idx_users_org_id' index already exists")

        # Ensure FK exists (after column definitions are normalized).
        if not _org_fk_present(conn):
            conn.execute(text("""
                ALTER TABLE users
                ADD CONSTRAINT fk_users_organization
                FOREIGN KEY (organization_id) REFERENCES organizations(organization_id)
                ON DELETE SET NULL
            """))
            print("[OK] Added FK 'fk_users_organization'")
        elif not _fk_exists(conn, "users", "fk_users_organization"):
            print("[SKIP] Equivalent FK already exists under a different constraint name")
        else:
            print("[SKIP] FK 'fk_users_organization' already exists")

        conn.commit()
        print("\n[DONE] Migration complete!")


if __name__ == '__main__':
    migrate()
