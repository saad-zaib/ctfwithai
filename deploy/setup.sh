#!/usr/bin/env bash
# CTFWithAI - Linux Server Setup Script
# Tested on Ubuntu 22.04 / Debian 12
# Usage: sudo bash deploy/setup.sh

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

info()    { echo -e "${CYAN}[setup]${NC} $*"; }
success() { echo -e "${GREEN}[ok]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[warn]${NC}  $*"; }
die()     { echo -e "${RED}[error]${NC} $*"; exit 1; }

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALL_DIR="/opt/ctfwithai"
USE_DOCKER=true

# ── Detect OS ─────────────────────────────────────────────────────────────────

if [[ "$(id -u)" -ne 0 ]]; then
  die "Run this script as root: sudo bash deploy/setup.sh"
fi

if ! command -v apt-get &>/dev/null; then
  die "This script requires a Debian/Ubuntu system (apt-get not found)."
fi

echo ""
echo "============================================================"
echo "  CTFWithAI - Server Setup"
echo "  Repo: $REPO_DIR"
echo "  Target: $INSTALL_DIR"
echo "============================================================"
echo ""

# ── Ask: Docker or systemd ────────────────────────────────────────────────────

read -rp "Deploy with Docker Compose? [Y/n]: " choice
if [[ "${choice,,}" == "n" ]]; then
  USE_DOCKER=false
fi

# ── Install Docker ────────────────────────────────────────────────────────────

install_docker() {
  if command -v docker &>/dev/null; then
    success "Docker already installed ($(docker --version | cut -d' ' -f3 | tr -d ','))"
    return
  fi
  info "Installing Docker..."
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg lsb-release
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
  chmod a+r /etc/apt/keyrings/docker.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
  https://download.docker.com/linux/ubuntu $(lsb_release -cs) stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
  systemctl enable --now docker
  success "Docker installed"
}

# ── Install Python 3.11 ───────────────────────────────────────────────────────

install_python() {
  if python3.11 --version &>/dev/null; then
    success "Python 3.11 already installed"
    return
  fi
  info "Installing Python 3.11..."
  apt-get update -qq
  apt-get install -y -qq software-properties-common
  add-apt-repository -y ppa:deadsnakes/ppa
  apt-get update -qq
  apt-get install -y -qq python3.11 python3.11-venv python3.11-dev
  success "Python 3.11 installed"
}

# ── Install MySQL (non-Docker only) ───────────────────────────────────────────

install_mysql() {
  if systemctl is-active --quiet mysql 2>/dev/null; then
    success "MySQL already running"
    return
  fi
  info "Installing MySQL 8..."
  apt-get update -qq
  apt-get install -y -qq mysql-server
  systemctl enable --now mysql
  success "MySQL installed and started"
}

# ── Copy repo to install dir ──────────────────────────────────────────────────

copy_repo() {
  info "Copying repo to $INSTALL_DIR..."
  mkdir -p "$INSTALL_DIR"
  rsync -a --exclude='.git' --exclude='**/__pycache__' \
    --exclude='**/node_modules' --exclude='**/env' --exclude='**/venv' \
    --exclude='**/workspace' --exclude='**/generated_machines' \
    "$REPO_DIR/" "$INSTALL_DIR/"
  success "Repo copied to $INSTALL_DIR"
}

# ── Create .env files ─────────────────────────────────────────────────────────

create_envs() {
  for svc in app engine; do
    env_file="$INSTALL_DIR/$svc/.env"
    example_file="$INSTALL_DIR/$svc/.env.example"
    if [[ -f "$env_file" ]]; then
      warn "$svc/.env already exists, skipping"
    else
      cp "$example_file" "$env_file"
      success "Created $svc/.env from .env.example"
      warn "Edit $env_file before starting the service"
    fi
  done
}

# ── Docker Compose deployment ──────────────────────────────────────────────────

deploy_docker() {
  info "Starting services with Docker Compose..."
  cd "$INSTALL_DIR"
  docker compose pull mysql 2>/dev/null || true
  docker compose up -d --build
  echo ""
  success "Services started. Check status with: docker compose ps"
  success "Logs: docker compose logs -f"
  success "Health: python3 $INSTALL_DIR/scripts/health.py --watch"
}

# ── systemd deployment ─────────────────────────────────────────────────────────

deploy_systemd() {
  info "Setting up Python virtual environments..."

  python3.11 -m venv "$INSTALL_DIR/engine/env"
  "$INSTALL_DIR/engine/env/bin/pip" install --quiet -r "$INSTALL_DIR/engine/requirements.txt"
  success "Engine venv ready"

  python3.11 -m venv "$INSTALL_DIR/app/venv"
  "$INSTALL_DIR/app/venv/bin/pip" install --quiet -r "$INSTALL_DIR/app/requirements.txt"
  success "App venv ready"

  mkdir -p "$INSTALL_DIR/engine/workspace"
  mkdir -p "$INSTALL_DIR/app/generated_machines"
  mkdir -p "$INSTALL_DIR/app/logs"

  info "Installing systemd service files..."
  cp "$INSTALL_DIR/deploy/systemd/ctfwithai-engine.service"  /etc/systemd/system/
  cp "$INSTALL_DIR/deploy/systemd/ctfwithai-app.service"     /etc/systemd/system/

  sed -i "s|/opt/ctfwithai|$INSTALL_DIR|g" /etc/systemd/system/ctfwithai-engine.service
  sed -i "s|/opt/ctfwithai|$INSTALL_DIR|g" /etc/systemd/system/ctfwithai-app.service

  info "Running migrations..."
  cd "$INSTALL_DIR/app"
  "$INSTALL_DIR/app/venv/bin/python" migrate_enterprise.py || warn "migrate_enterprise failed (DB may not be ready yet)"
  "$INSTALL_DIR/app/venv/bin/python" migrate_rbac.py       || warn "migrate_rbac failed (DB may not be ready yet)"

  systemctl daemon-reload
  systemctl enable --now ctfwithai-engine
  sleep 5
  systemctl enable --now ctfwithai-app

  echo ""
  success "Services started"
  success "Status:  systemctl status ctfwithai-app ctfwithai-engine"
  success "Logs:    journalctl -u ctfwithai-app -f"
  success "Health:  python3 $INSTALL_DIR/scripts/health.py --watch"
}

# ── Main ──────────────────────────────────────────────────────────────────────

install_docker

if $USE_DOCKER; then
  copy_repo
  create_envs
  echo ""
  warn "Before continuing, edit these files with your credentials:"
  warn "  $INSTALL_DIR/app/.env"
  warn "  $INSTALL_DIR/engine/.env"
  echo ""
  read -rp "Have you filled in both .env files? [y/N]: " ready
  if [[ "${ready,,}" != "y" ]]; then
    info "Run 'docker compose up -d --build' in $INSTALL_DIR when ready."
    exit 0
  fi
  deploy_docker
else
  install_python
  install_mysql
  copy_repo
  create_envs
  echo ""
  warn "Before continuing, edit these files with your credentials:"
  warn "  $INSTALL_DIR/app/.env"
  warn "  $INSTALL_DIR/engine/.env"
  echo ""
  read -rp "Have you filled in both .env files? [y/N]: " ready
  if [[ "${ready,,}" != "y" ]]; then
    info "Run 'sudo bash $INSTALL_DIR/deploy/setup.sh' again when ready, or start services manually."
    exit 0
  fi
  deploy_systemd
fi

echo ""
echo "============================================================"
echo "  Setup complete."
echo "  Backend API:  http://$(hostname -I | awk '{print $1}'):8000"
echo "  Engine API:   http://$(hostname -I | awk '{print $1}'):9001"
echo "  Swagger docs: http://$(hostname -I | awk '{print $1}'):8000/api/docs"
echo "============================================================"
echo ""
