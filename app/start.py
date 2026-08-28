#!/usr/bin/env python3
"""
CTFWithAI Platform Startup Script (Cross-Platform, Linux-first)
Starts: MySQL → API Server → LabApp
"""

import os
import sys
import time
import subprocess
import urllib.request
import socket
from urllib.parse import urlparse
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")
except ImportError:
    pass

# Ensure startup always runs inside the project/runtime virtualenv so imports
# (pymysql, fastapi, uvicorn, etc.) are consistent across environments.
PREFERRED_PYTHONS = [
    "/root/env/bin/python",
    str(Path(__file__).resolve().parent / "env" / "bin" / "python"),
]
for _py in PREFERRED_PYTHONS:
    if _py and os.path.isfile(_py) and os.access(_py, os.X_OK):
        if os.path.realpath(sys.executable) != os.path.realpath(_py):
            os.execv(_py, [_py, __file__, *sys.argv[1:]])
        break

# ── Config ────────────────────────────────────────────────────────────────────

SCRIPT_DIR    = os.path.dirname(os.path.abspath(__file__))
IS_WINDOWS    = sys.platform == "win32"
SERVER_HOST   = os.environ.get("SERVER_HOST", "http://localhost").rstrip("/")
API_PORT      = int(os.environ.get("APP_PORT", 8000))
# Chat state is kept in-process (core/labapp.py -> history_data).
# Running multiple workers causes turn-to-turn memory loss unless
# state is externalized (Redis/DB). Default to 1 for quality/stability.
API_WORKERS   = int(os.environ.get("API_WORKERS", "1"))
MYSQL_SERVICE = None  # None = auto-detect
VENV_PYTHON   = os.path.join(SCRIPT_DIR, "env", "bin", "python")
PYTHON_BIN    = VENV_PYTHON if os.path.isfile(VENV_PYTHON) else sys.executable

# ── Colors ────────────────────────────────────────────────────────────────────

if IS_WINDOWS:
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleMode(ctypes.windll.kernel32.GetStdHandle(-11), 7)
    except Exception:
        pass

RED    = "\033[0;31m"
GREEN  = "\033[0;32m"
YELLOW = "\033[1;33m"
BLUE   = "\033[0;34m"
CYAN   = "\033[0;36m"
NC     = "\033[0m"

def cprint(color, msg):
    print(f"{color}{msg}{NC}")


def _db_tcp_reachable() -> bool:
    """
    Check DATABASE_URL host:port reachability.
    This allows startup to continue when MySQL is externally managed
    (container/managed service) and systemctl is not applicable.
    """
    db_url = os.environ.get("DATABASE_URL", "")
    if not db_url:
        return False
    try:
        # Handle SQLAlchemy URL like mysql+pymysql://user:pass@host:3306/db
        raw = db_url.replace("mysql+pymysql://", "mysql://", 1)
        parsed = urlparse(raw)
        host = parsed.hostname
        port = parsed.port or 3306
        if not host:
            return False
        with socket.create_connection((host, port), timeout=3):
            return True
    except Exception:
        return False

# ── Process helpers ───────────────────────────────────────────────────────────

def kill_port(port):
    if IS_WINDOWS:
        try:
            result = subprocess.run(["netstat", "-ano"], capture_output=True,
                                    text=True, timeout=10)
            pids = set()
            for line in result.stdout.splitlines():
                if f":{port} " in line and "LISTENING" in line:
                    try:
                        pids.add(int(line.split()[-1]))
                    except ValueError:
                        pass
            for pid in pids:
                subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"],
                               capture_output=True, timeout=10)
        except Exception:
            pass
    else:
        try:
            subprocess.run(["fuser", "-k", f"{port}/tcp"],
                           capture_output=True, timeout=10)
        except FileNotFoundError:
            try:
                r = subprocess.run(["lsof", "-ti", f"tcp:{port}"],
                                   capture_output=True, text=True, timeout=10)
                for pid in r.stdout.split():
                    try:
                        subprocess.run(["kill", "-9", pid], capture_output=True)
                    except Exception:
                        pass
            except Exception:
                pass


def pkill(pattern):
    if IS_WINDOWS:
        try:
            ps = (
                f"Get-WmiObject Win32_Process | "
                f"Where-Object {{ $_.CommandLine -like '*{pattern}*' }} | "
                f"ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }}"
            )
            subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                           capture_output=True, timeout=15)
        except Exception:
            pass
    else:
        try:
            subprocess.run(["pkill", "-9", "-f", pattern], capture_output=True, timeout=10)
        except Exception:
            pass


def write_pid(filename, pid):
    with open(os.path.join(SCRIPT_DIR, filename), "w") as f:
        f.write(str(pid))


def popen(cmd, cwd, logfile, env=None):
    kwargs = dict(
        cwd=cwd,
        stdout=logfile,
        stderr=subprocess.STDOUT,
        env=env,
    )
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True

    if isinstance(cmd, str):
        kwargs["shell"] = True
    return subprocess.Popen(cmd, **kwargs)


def open_log(name):
    path = os.path.join(SCRIPT_DIR, "logs", name)
    return open(path, "w"), path


# ── [1/3] MySQL ───────────────────────────────────────────────────────────────

def detect_mysql_service():
    if MYSQL_SERVICE:
        return MYSQL_SERVICE
    if not IS_WINDOWS:
        return "mysql"
    candidates = ["MySQL80", "MySQL", "MySQL57", "MySQL84", "MySQL90", "MariaDB"]
    try:
        result = subprocess.run(
            ["sc", "query", "type=", "service", "state=", "all"],
            capture_output=True, text=True, timeout=15
        )
        for name in candidates:
            if name.lower() in result.stdout.lower():
                return name
    except Exception:
        pass
    return "MySQL80"


def check_mysql():
    cprint(YELLOW, "[1/3] Checking MySQL...")

    # If DB is already reachable, don't require local service management.
    if _db_tcp_reachable():
        cprint(GREEN, "  ✓ MySQL is reachable via DATABASE_URL")
        print()
        return

    svc = detect_mysql_service()

    if IS_WINDOWS:
        active = "RUNNING" in subprocess.run(
            ["sc", "query", svc], capture_output=True, text=True, timeout=10
        ).stdout
        start_cmd = ["net", "start", svc]
        check_cmd = ["sc", "query", svc]
        check_key = "RUNNING"
    else:
        active = subprocess.run(
            ["systemctl", "is-active", svc],
            capture_output=True, text=True, timeout=10
        ).stdout.strip() == "active"
        start_cmd = ["sudo", "systemctl", "start", svc]
        check_cmd = ["systemctl", "is-active", svc]
        check_key = "active"

    if active:
        cprint(GREEN, f"  ✓ MySQL is running (service: {svc})")
        print()
        return

    cprint(YELLOW, f"  Starting MySQL service '{svc}'...")
    try:
        subprocess.run(start_cmd, capture_output=True, text=True, timeout=30)
        time.sleep(2)
        check = subprocess.run(check_cmd, capture_output=True, text=True, timeout=10)
        if check_key in check.stdout:
            cprint(GREEN, "  ✓ MySQL started")
            print()
            return
    except Exception as e:
        cprint(RED, f"  ❌ Error starting MySQL: {e}")

    cprint(RED, f"  ❌ Could not start MySQL (service: {svc})")
    if _db_tcp_reachable():
        cprint(YELLOW, "  ⚠️  Local service check failed, but DATABASE_URL is reachable. Continuing...")
        print()
        return
    if IS_WINDOWS:
        print(f"  Run as Administrator: net start {svc}")
    else:
        print(f"  Run: sudo systemctl start {svc}")
    sys.exit(1)


# ── [1.5/3] DB Migrations ──────────────────────────────────────────────────────

def run_migrations():
    """Idempotent schema migrations — adds any missing columns/indexes."""
    cprint(YELLOW, "[1.5/3] Running DB migrations...")
    try:
        import re
        import pymysql
        from dotenv import load_dotenv
        load_dotenv(dotenv_path=Path(__file__).resolve().parent / ".env")
        db_url = os.environ.get("DATABASE_URL", "")
        m = re.match(r"mysql\+pymysql://([^:]+):([^@]+)@([^:/]+)(?::(\d+))?/(.+)", db_url)
        if not m:
            cprint(YELLOW, "  ⚠️  Could not parse DATABASE_URL — skipping migrations")
            return
        user, pwd, host, port, dbname = m.groups()
        port = int(port) if port else 3306
        conn = pymysql.connect(host=host, port=port, user=user, password=pwd, database=dbname)
        cur = conn.cursor()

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
            (
                "generated_machines", "expires_at",
                "ALTER TABLE generated_machines ADD COLUMN expires_at DATETIME NULL"
            ),
            (
                "generated_machines", "last_extended_at",
                "ALTER TABLE generated_machines ADD COLUMN last_extended_at DATETIME NULL"
            ),
        ]
        added = []
        for table, col, sql in migrations:
            cur.execute(
                "SELECT COUNT(*) FROM information_schema.columns "
                "WHERE table_schema=%s AND table_name=%s AND column_name=%s",
                (dbname, table, col),
            )
            if cur.fetchone()[0] == 0:
                cur.execute(sql)
                conn.commit()
                added.append(f"{table}.{col}")

        # Indexes
        index_migrations = [
            ("campaigns", "idx_campaign_org", "CREATE INDEX idx_campaign_org ON campaigns(organization_id)"),
            ("generated_machines", "idx_gm_expires_at", "CREATE INDEX idx_gm_expires_at ON generated_machines(expires_at)"),
            ("generated_machines", "idx_gm_last_extended_at", "CREATE INDEX idx_gm_last_extended_at ON generated_machines(last_extended_at)"),
        ]
        for table, idx_name, sql in index_migrations:
            cur.execute(
                "SELECT COUNT(*) FROM information_schema.statistics "
                "WHERE table_schema=%s AND table_name=%s AND index_name=%s",
                (dbname, table, idx_name),
            )
            if cur.fetchone()[0] == 0:
                try:
                    cur.execute(sql)
                    conn.commit()
                    added.append(f"index:{idx_name}")
                except Exception:
                    pass

        # Billing manual payment workflow tables
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS billing_payment_requests (
              id INT AUTO_INCREMENT PRIMARY KEY,
              request_id VARCHAR(64) NOT NULL UNIQUE,
              user_id VARCHAR(64) NOT NULL,
              target_plan_code VARCHAR(32) NOT NULL,
              amount_usd FLOAT NOT NULL DEFAULT 0,
              currency VARCHAR(8) NOT NULL DEFAULT 'USD',
              reference_code VARCHAR(64) NOT NULL UNIQUE,
              status VARCHAR(32) NOT NULL DEFAULT 'awaiting_payment',
              expires_at DATETIME NULL,
              payee_details JSON NULL,
              metadata JSON NULL,
              proof_submitted_at DATETIME NULL,
              proof_transaction_id VARCHAR(128) NULL,
              proof_payer_name VARCHAR(256) NULL,
              proof_payer_email VARCHAR(256) NULL,
              proof_amount FLOAT NULL,
              proof_currency VARCHAR(8) NULL,
              proof_paid_at DATETIME NULL,
              proof_notes TEXT NULL,
              proof_attachment_url VARCHAR(1024) NULL,
              review_admin_user_id VARCHAR(64) NULL,
              review_decision VARCHAR(32) NULL,
              review_reason TEXT NULL,
              reviewed_at DATETIME NULL,
              applied_at DATETIME NULL,
              canceled_at DATETIME NULL,
              created_at DATETIME NULL,
              updated_at DATETIME NULL,
              INDEX idx_bpr_user_status (user_id, status),
              INDEX idx_bpr_user_created (user_id, created_at),
              INDEX idx_bpr_status (status),
              INDEX idx_bpr_reference_code (reference_code),
              INDEX idx_bpr_proof_txn (proof_transaction_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        conn.commit()

        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS billing_payment_request_events (
              id INT AUTO_INCREMENT PRIMARY KEY,
              request_id VARCHAR(64) NOT NULL,
              actor_user_id VARCHAR(64) NULL,
              event_type VARCHAR(64) NOT NULL,
              details JSON NULL,
              created_at DATETIME NULL,
              INDEX idx_bpre_request_created (request_id, created_at),
              INDEX idx_bpre_actor (actor_user_id),
              INDEX idx_bpre_event_type (event_type)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """
        )
        conn.commit()

        conn.close()
        if added:
            cprint(GREEN, f"  ✓ Migrated: {', '.join(added)}")
        else:
            cprint(GREEN, "  ✓ DB schema is up to date")
        print()
    except Exception as e:
        cprint(YELLOW, f"  ⚠️  Migration warning (non-fatal): {e}")
        print()


# ── [2/3] API ─────────────────────────────────────────────────────────────────

def start_api():
    cprint(YELLOW, "[2/3] Starting API Server...")
    kill_port(API_PORT)
    pkill("web.api.main")
    time.sleep(1)

    log_file, log_path = open_log("api.log")
    proc = popen(
        [PYTHON_BIN, "-m", "uvicorn", "web.api.main:app",
         "--host", "0.0.0.0", "--port", str(API_PORT), "--workers", str(API_WORKERS),
         "--no-server-header"],
        cwd=SCRIPT_DIR, logfile=log_file
    )
    write_pid(".api.pid", proc.pid)
    time.sleep(4)

    if proc.poll() is not None:
        cprint(RED, f"  ❌ API failed to start. Check logs/api.log")
        _tail_log(log_path)
        sys.exit(1)

    cprint(GREEN, f"  ✓ API started (PID: {proc.pid})")
    print(f"    URL:  {SERVER_HOST}:{API_PORT}")
    print(f"    Docs: {SERVER_HOST}:{API_PORT}/docs")

    try:
        urllib.request.urlopen(f"http://localhost:{API_PORT}/api/lab/status", timeout=5)
        cprint(GREEN, "    ✓ Lab API responding")
    except Exception:
        cprint(YELLOW, "    ⚠️  Lab API not responding yet (may still be initializing)")

    print()
    return proc


# ── Summary ───────────────────────────────────────────────────────────────────

def show_summary():
    host = SERVER_HOST
    engine = os.environ.get("CTF_ENGINE_URL", "http://52.87.168.111:9001")
    print()
    print("╔═══════════════════════════════════════════════════════════╗")
    print("║              CTFWITHAI IS NOW RUNNING                     ║")
    print("╚═══════════════════════════════════════════════════════════╝")
    print()
    cprint(GREEN, "  🌐 Services:")
    print(f"    • API:        {host}:{API_PORT}")
    print(f"    • API Docs:   {host}:{API_PORT}/docs")
    print(f"    • CTF Engine: {engine}")
    print(f"    • MySQL:      localhost:3306")
    print()
    cprint(YELLOW, "  📋 Logs: logs/api.log")
    print()
    cprint(YELLOW, "  🛠️  Stop all: python stop.py")
    print()


# ── Helpers ───────────────────────────────────────────────────────────────────

def _tail_log(path, lines=20):
    try:
        with open(path) as f:
            for line in f.readlines()[-lines:]:
                print(f"    {line.rstrip()}")
    except Exception:
        pass


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    print()
    print("╔═══════════════════════════════════════════════════════════╗")
    print("║         CTFWITHAI PLATFORM STARTUP (VulnForge)            ║")
    print(f"║              Server: {SERVER_HOST:<38}║")
    print("╚═══════════════════════════════════════════════════════════╝")
    print()

    os.makedirs(os.path.join(SCRIPT_DIR, "logs"), exist_ok=True)

    try:
        check_mysql()
        run_migrations()
        start_api()
        show_summary()
    except KeyboardInterrupt:
        print()
        cprint(YELLOW, "  Interrupted. Run 'python stop.py' to stop all services.")
        sys.exit(0)


if __name__ == "__main__":
    main()
