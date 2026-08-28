#!/bin/bash
set -e

echo "[entrypoint] Waiting for MySQL..."
until python3 - <<'EOF'
import os, sys, re
try:
    import pymysql
    from dotenv import load_dotenv
    load_dotenv()
    db_url = os.environ.get("DATABASE_URL", "")
    m = re.match(r"mysql\+pymysql://([^:]+):([^@]+)@([^:/]+)(?::(\d+))?/(.+)", db_url)
    if not m:
        sys.exit(1)
    user, pwd, host, port, db = m.groups()
    pymysql.connect(host=host, port=int(port or 3306), user=user, password=pwd, database=db)
    sys.exit(0)
except Exception:
    sys.exit(1)
EOF
do
  sleep 2
done
echo "[entrypoint] MySQL is ready."

echo "[entrypoint] Running migrations..."
python3 migrate_enterprise.py || true
python3 migrate_rbac.py || true
echo "[entrypoint] Migrations done."

echo "[entrypoint] Starting API server on port ${APP_PORT:-8000}..."
exec python3 -m uvicorn web.api.main:app \
  --host 0.0.0.0 \
  --port "${APP_PORT:-8000}" \
  --no-server-header
