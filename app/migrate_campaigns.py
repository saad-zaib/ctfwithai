"""
migrate_campaigns.py
Idempotent migration: adds missing columns to the campaigns table.
Safe to run multiple times. Works on Windows and Linux.
"""
from pathlib import Path
from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().parent / ".env")

import os
import re
import sys
import pymysql

db_url = os.environ.get("DATABASE_URL", "")
m = re.match(r"mysql\+pymysql://([^:]+):([^@]+)@([^:/]+)(?::(\d+))?/(.+)", db_url)
if not m:
    print(f"ERROR: Could not parse DATABASE_URL: {db_url[:60]}")
    sys.exit(1)

user, pwd, host, port, dbname = m.groups()
port = int(port) if port else 3306

try:
    conn = pymysql.connect(host=host, port=port, user=user, password=pwd, database=dbname)
except Exception as e:
    print(f"ERROR: Could not connect to database: {e}")
    sys.exit(1)

cur = conn.cursor()

# ── Column migrations ─────────────────────────────────────────────────────────
migrations = [
    (
        "campaigns", "created_by_role",
        "ALTER TABLE campaigns ADD COLUMN created_by_role VARCHAR(32) NOT NULL DEFAULT 'individual'"
    ),
    (
        "campaigns", "organization_id",
        "ALTER TABLE campaigns ADD COLUMN organization_id VARCHAR(64) NULL"
    ),
    (
        "campaigns", "max_shares",
        "ALTER TABLE campaigns ADD COLUMN max_shares INT NOT NULL DEFAULT 5"
    ),
    (
        "users", "phone",
        "ALTER TABLE users ADD COLUMN phone VARCHAR(32) NULL"
    ),
    (
        "pending_registrations", "phone",
        "ALTER TABLE pending_registrations ADD COLUMN phone VARCHAR(32) NULL"
    ),
    # campaign_assignments may also be missing time_limit and similar if older schema
]

for table, col, sql in migrations:
    cur.execute(
        "SELECT COUNT(*) FROM information_schema.columns "
        "WHERE table_schema=%s AND table_name=%s AND column_name=%s",
        (dbname, table, col),
    )
    exists = cur.fetchone()[0]
    if exists:
        print(f"  [SKIP] {table}.{col} already exists")
    else:
        cur.execute(sql)
        conn.commit()
        print(f"  [ADD]  {table}.{col} added successfully")

# ── Index migrations ──────────────────────────────────────────────────────────
indexes = [
    ("campaigns", "idx_campaign_org", "CREATE INDEX idx_campaign_org ON campaigns(organization_id)"),
]

for table, idx_name, sql in indexes:
    cur.execute(
        "SELECT COUNT(*) FROM information_schema.statistics "
        "WHERE table_schema=%s AND table_name=%s AND index_name=%s",
        (dbname, table, idx_name),
    )
    exists = cur.fetchone()[0]
    if exists:
        print(f"  [SKIP] index {idx_name} already exists")
    else:
        try:
            cur.execute(sql)
            conn.commit()
            print(f"  [ADD]  index {idx_name} added successfully")
        except Exception as e:
            print(f"  [WARN] index {idx_name}: {e}")

conn.close()
print("\nMigration complete! All errors should now be resolved.")
