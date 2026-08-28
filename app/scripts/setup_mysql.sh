#!/usr/bin/env bash
set -euo pipefail

# Idempotent MySQL bootstrap for fresh Ubuntu deploys.
# Usage:
#   sudo bash scripts/setup_mysql.sh
#   sudo MYSQL_ROOT_PASSWORD='rootpass' bash scripts/setup_mysql.sh

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${PROJECT_ROOT}/.env"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "ERROR: .env not found at ${ENV_FILE}"
  exit 1
fi

load_env_file() {
  # Loads KEY=VALUE pairs from .env into current shell.
  # Supports optional 'export KEY=VALUE' format and ignores comments/blank lines.
  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"

    [[ -z "${line}" ]] && continue
    [[ "${line}" == \#* ]] && continue
    [[ "${line}" == export\ * ]] && line="${line#export }"
    [[ "${line}" != *=* ]] && continue

    local key="${line%%=*}"
    local value="${line#*=}"

    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"

    if [[ ( "${value}" == \"*\" && "${value}" == *\" ) || ( "${value}" == \'*\' && "${value}" == *\' ) ]]; then
      value="${value:1:${#value}-2}"
    fi

    export "${key}=${value}"
  done < "${ENV_FILE}"
}

parse_database_url_if_needed() {
  if [[ -n "${DB_HOST:-}" && -n "${DB_PORT:-}" && -n "${DB_USER:-}" && -n "${DB_PASSWORD:-}" && -n "${DB_NAME:-}" ]]; then
    return 0
  fi

  if [[ -z "${DATABASE_URL:-}" ]]; then
    return 0
  fi

  # Parse mysql+pymysql://user:pass@host:port/dbname with Python.
  local parsed
  parsed="$(
    python3 - <<'PY'
import os
import urllib.parse

url = os.environ.get("DATABASE_URL", "")
if not url:
    raise SystemExit(0)

parsed = urllib.parse.urlparse(url)
username = urllib.parse.unquote(parsed.username or "")
password = urllib.parse.unquote(parsed.password or "")
host = parsed.hostname or ""
port = parsed.port or ""
dbname = (parsed.path or "").lstrip("/")

print(username)
print(password)
print(host)
print(port)
print(dbname)
PY
  )"

  if [[ -n "${parsed}" ]]; then
    DB_USER="${DB_USER:-$(echo "${parsed}" | sed -n '1p')}"
    DB_PASSWORD="${DB_PASSWORD:-$(echo "${parsed}" | sed -n '2p')}"
    DB_HOST="${DB_HOST:-$(echo "${parsed}" | sed -n '3p')}"
    DB_PORT="${DB_PORT:-$(echo "${parsed}" | sed -n '4p')}"
    DB_NAME="${DB_NAME:-$(echo "${parsed}" | sed -n '5p')}"

    export DB_USER DB_PASSWORD DB_HOST DB_PORT DB_NAME
  fi
}

require_var() {
  local name="$1"
  local value="${!name:-}"
  if [[ -z "${value}" ]]; then
    echo "ERROR: Required variable '${name}' is missing. Check ${ENV_FILE}."
    exit 1
  fi
}

require_safe_identifier() {
  local name="$1"
  local value="${!name:-}"
  if [[ ! "${value}" =~ ^[A-Za-z0-9_]+$ ]]; then
    echo "ERROR: '${name}' must contain only letters, numbers, or underscore."
    echo "       Got: ${value}"
    exit 1
  fi
}

install_mysql_if_needed() {
  if command -v mysql >/dev/null 2>&1; then
    return 0
  fi

  echo "MySQL client/server not found. Installing mysql-server..."
  apt-get update -y
  DEBIAN_FRONTEND=noninteractive apt-get install -y mysql-server
}

start_mysql_service() {
  if systemctl cat mysql >/dev/null 2>&1; then
    systemctl enable --now mysql
    return 0
  fi

  if systemctl cat mariadb >/dev/null 2>&1; then
    systemctl enable --now mariadb
    return 0
  fi

  echo "ERROR: Could not find mysql/mariadb systemd service."
  exit 1
}

run_mysql_as_root() {
  local sql="$1"

  if [[ -n "${MYSQL_ROOT_PASSWORD:-}" ]]; then
    mysql -uroot -p"${MYSQL_ROOT_PASSWORD}" -e "${sql}"
  else
    mysql -uroot -e "${sql}" || {
      echo "ERROR: Cannot authenticate as MySQL admin user 'root' without password."
      echo "Run again with:"
      echo "  sudo MYSQL_ROOT_PASSWORD='your_mysql_root_password' bash scripts/setup_mysql.sh"
      exit 1
    }
  fi
}

sql_escape_literal() {
  local value="$1"
  # Escape single quotes for SQL string literals.
  value="${value//\'/\'\'}"
  printf "%s" "${value}"
}

verify_connection() {
  local sql="SELECT 1;"
  mysql --protocol=TCP \
    -h "${DB_HOST}" \
    -P "${DB_PORT}" \
    -u "${DB_USER}" \
    -p"${DB_PASSWORD}" \
    "${DB_NAME}" \
    -e "${sql}" >/dev/null
}

main() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Please run as root: sudo bash scripts/setup_mysql.sh"
    exit 1
  fi

  load_env_file
  parse_database_url_if_needed

  DB_PORT="${DB_PORT:-3306}"
  export DB_PORT

  require_var DB_HOST
  require_var DB_PORT
  require_var DB_USER
  require_var DB_PASSWORD
  require_var DB_NAME
  require_safe_identifier DB_USER
  require_safe_identifier DB_NAME

  install_mysql_if_needed
  start_mysql_service

  echo "Configuring MySQL for database '${DB_NAME}' and user '${DB_USER}'..."

  local user_escaped password_escaped
  user_escaped="$(sql_escape_literal "${DB_USER}")"
  password_escaped="$(sql_escape_literal "${DB_PASSWORD}")"

  run_mysql_as_root "CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"

  if [[ "${DB_USER}" == "root" ]]; then
    # Ubuntu often defaults root to auth_socket; force password auth for TCP clients.
    run_mysql_as_root "CREATE USER IF NOT EXISTS 'root'@'127.0.0.1' IDENTIFIED BY '${password_escaped}';"
    run_mysql_as_root "ALTER USER 'root'@'localhost' IDENTIFIED WITH mysql_native_password BY '${password_escaped}';"
    run_mysql_as_root "ALTER USER 'root'@'127.0.0.1' IDENTIFIED WITH mysql_native_password BY '${password_escaped}';"
    run_mysql_as_root "GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION;"
    run_mysql_as_root "GRANT ALL PRIVILEGES ON *.* TO 'root'@'127.0.0.1' WITH GRANT OPTION;"
    run_mysql_as_root "FLUSH PRIVILEGES;"
  else
    run_mysql_as_root "CREATE USER IF NOT EXISTS '${user_escaped}'@'localhost' IDENTIFIED BY '${password_escaped}';"
    run_mysql_as_root "ALTER USER '${user_escaped}'@'localhost' IDENTIFIED BY '${password_escaped}';"
    run_mysql_as_root "GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${user_escaped}'@'localhost';"
    run_mysql_as_root "FLUSH PRIVILEGES;"
  fi

  echo "Verifying DB connectivity with app credentials..."
  verify_connection

  cat <<EOF
MySQL setup complete.

Next steps:
1) source venv/bin/activate
2) python migrate_enterprise.py
3) python migrate_rbac.py
EOF
}

main "$@"
